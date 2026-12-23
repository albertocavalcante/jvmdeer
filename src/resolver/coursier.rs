//! Coursier-based resolver backend.
//!
//! Uses Coursier CLI for dependency resolution with JSON output for
//! structured dependency graph information.

use std::path::PathBuf;
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use serde::Deserialize;
use tokio::process::Command;
use tracing::{debug, info, warn};

use super::{Resolution, ResolvedArtifact, Resolver};
use crate::config::{Config, CoursierConfig};

const CACHE_DIR: &str = ".cache/jvmdeer";

/// Maximum concurrent checksum fetches.
const MAX_CONCURRENT_FETCHES: usize = 16;

/// Coursier JSON output from `cs fetch --json-output-file`.
#[derive(Debug, Deserialize)]
struct CoursierOutput {
    dependencies: Vec<CoursierArtifact>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CoursierArtifact {
    coord: String,
    #[serde(default)]
    direct_dependencies: Vec<String>,
}

/// Checksum with metadata about where it was found.
#[derive(Debug, Clone)]
struct Checksum {
    value: String,
    is_sha256: bool,
    repository: String,
}

/// Coursier resolver that shells out to the `cs` CLI.
pub struct CoursierResolver {
    binary: PathBuf,
}

impl CoursierResolver {
    pub fn new() -> Self {
        Self::with_config(&CoursierConfig::default())
    }

    pub fn with_config(config: &CoursierConfig) -> Self {
        let config = config.clone().with_env_overrides();
        Self {
            binary: Self::find_binary(&config),
        }
    }

    fn find_binary(config: &CoursierConfig) -> PathBuf {
        // 1. Explicit config path
        if let Some(path) = &config.binary {
            let p = PathBuf::from(path);
            if p.exists() {
                debug!("Using Coursier from config: {}", p.display());
                return p;
            }
            warn!("Configured Coursier path does not exist: {}", p.display());
        }

        // 2. Search PATH
        for name in ["cs", "coursier"] {
            if let Some(p) = find_in_path(name) {
                debug!("Found Coursier in PATH: {}", p.display());
                return p;
            }
        }

        // 3. Check cache
        if let Some(p) = Self::cached_path()
            && p.exists()
        {
            debug!("Using cached Coursier: {}", p.display());
            return p;
        }

        // Will attempt download later
        PathBuf::from("cs")
    }

    fn cached_path() -> Option<PathBuf> {
        dirs::home_dir().map(|h| h.join(CACHE_DIR).join("cs"))
    }

    async fn ensure_binary(&self, config: &CoursierConfig) -> Result<PathBuf> {
        if self.binary.exists() {
            return Ok(self.binary.clone());
        }

        let config = config.clone().with_env_overrides();
        let (url, sha256) = match &config.url {
            Some(u) => (u.as_str(), config.sha256.as_deref()),
            None => Self::default_download_url(),
        };

        info!("Downloading Coursier from {url}");
        Self::download(url, sha256).await
    }

    // Pinned Coursier version with checksums for supply-chain security.
    // Update these when upgrading Coursier.
    #[allow(dead_code)]
    const COURSIER_VERSION: &str = "2.1.24";

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    const fn default_download_url() -> (&'static str, Option<&'static str>) {
        (
            "https://github.com/coursier/coursier/releases/download/v2.1.24/cs-aarch64-apple-darwin.gz",
            Some("c0e376d615ed6075cc7dc63c66b1fa2a3c3a2c70c8f5c96b6b5010da4f7c2092"),
        )
    }

    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    const fn default_download_url() -> (&'static str, Option<&'static str>) {
        (
            "https://github.com/coursier/coursier/releases/download/v2.1.24/cs-x86_64-apple-darwin.gz",
            Some("c8f0a27d3cb6a7fb9a9b124a2ebca81187598f694875d1412e43d68da0323448"),
        )
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    const fn default_download_url() -> (&'static str, Option<&'static str>) {
        (
            "https://github.com/coursier/coursier/releases/download/v2.1.24/cs-x86_64-pc-linux.gz",
            Some("03f731c3d1dd304c5946cbe42e6b727d8fd2b6f4dd5cb64c58fcd9239e45e017"),
        )
    }

    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64")
    )))]
    const fn default_download_url() -> (&'static str, Option<&'static str>) {
        (
            "https://github.com/coursier/coursier/releases/download/v2.1.24/coursier.jar",
            Some("76e38746878cdb9debc0f86d8db824e97e32b82a733abad7ffe49c8ba0e0462f"),
        )
    }

    async fn download(url: &str, expected_sha256: Option<&str>) -> Result<PathBuf> {
        // Validate URL scheme
        validate_url(url)?;

        let cache_path = Self::cached_path().context("Could not determine cache directory")?;

        if let Some(parent) = cache_path.parent() {
            tokio::fs::create_dir_all(parent).await.with_context(|| {
                format!("Failed to create cache directory: {}", parent.display())
            })?;
        }

        // Download
        let data = download_bytes(url).await?;

        // Decompress if needed
        let content = if std::path::Path::new(url)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"))
        {
            decompress_gzip(&data)?
        } else {
            data
        };

        // Verify checksum - this is critical for supply-chain security
        if let Some(expected) = expected_sha256 {
            let actual = sha256_hex(&content);
            if actual != expected {
                bail!("SHA256 mismatch for {url}:\n  expected: {expected}\n  actual:   {actual}");
            }
            debug!("Verified SHA256 for {url}");
        } else {
            warn!("No SHA256 checksum provided for {url} - skipping verification");
        }

        // Write to cache
        tokio::fs::write(&cache_path, &content)
            .await
            .with_context(|| format!("Failed to write Coursier to {}", cache_path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cache_path, std::fs::Permissions::from_mode(0o755))
                .with_context(|| {
                    format!("Failed to set permissions on {}", cache_path.display())
                })?;
        }

        info!("Downloaded Coursier to {}", cache_path.display());
        Ok(cache_path)
    }

    /// Resolve dependencies using Coursier's JSON output.
    async fn fetch_dependencies(&self, config: &Config) -> Result<Vec<CoursierArtifact>> {
        let binary = self.ensure_binary(&config.coursier).await?;
        let json_path =
            std::env::temp_dir().join(format!("jvmdeer-{}-{}.json", std::process::id(), uuid()));

        // Ensure cleanup on any exit path
        let _cleanup = TempFileGuard(&json_path);

        let mut cmd = Command::new(&binary);
        cmd.arg("fetch").arg("--json-output-file").arg(&json_path);

        for repo in &config.repositories {
            validate_url(repo)?;
            cmd.arg("-r").arg(repo);
        }
        for exclusion in &config.exclusions {
            cmd.arg("-E").arg(exclusion);
        }
        for dep in &config.dependencies {
            cmd.arg(dep);
        }

        debug!("Running: {:?}", cmd);

        let output = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .context("Failed to run Coursier")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("Coursier failed: {stderr}");
        }

        let json = tokio::fs::read_to_string(&json_path)
            .await
            .with_context(|| format!("Failed to read Coursier output: {}", json_path.display()))?;

        let result: CoursierOutput =
            serde_json::from_str(&json).context("Failed to parse Coursier JSON output")?;
        Ok(result.dependencies)
    }
}

impl Default for CoursierResolver {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Resolver for CoursierResolver {
    async fn resolve(&self, config: &Config) -> Result<Resolution> {
        let deps = self.fetch_dependencies(config).await?;
        debug!("Resolved {} artifacts", deps.len());

        // Fetch checksums in parallel with bounded concurrency
        let repos = config.repositories.clone();
        let mut futures = FuturesUnordered::new();
        let mut pending_deps: Vec<_> = deps.into_iter().collect();

        // Process in batches to limit concurrency
        let mut artifacts = Vec::with_capacity(pending_deps.len());

        while !pending_deps.is_empty() || !futures.is_empty() {
            // Add more futures up to the concurrency limit
            while futures.len() < MAX_CONCURRENT_FETCHES && !pending_deps.is_empty() {
                let dep = pending_deps.pop().unwrap();
                let repos = repos.clone();

                futures.push(async move {
                    let parsed = parse_coordinate(&dep.coord).map(|coord| {
                        let (group, artifact, version) = coord.gav();
                        (group.to_owned(), artifact.to_owned(), version.to_owned())
                    });
                    (dep, parsed, repos)
                });
            }

            // Wait for one to complete
            if let Some((dep, parsed, repos)) = futures.next().await {
                let (group_id, artifact_id, version) = match parsed {
                    Ok(c) => c,
                    Err(e) => {
                        warn!("Skipping invalid coordinate '{}': {e}", dep.coord);
                        continue;
                    }
                };

                let checksum = fetch_checksum(&group_id, &artifact_id, &version, &repos).await;

                artifacts.push(ResolvedArtifact {
                    group_id,
                    artifact_id,
                    version,
                    sha256: checksum
                        .as_ref()
                        .filter(|c| c.is_sha256)
                        .map(|c| c.value.clone()),
                    sha1: checksum
                        .as_ref()
                        .filter(|c| !c.is_sha256)
                        .map(|c| c.value.clone()),
                    repository: checksum.map(|c| c.repository),
                    dependencies: dep.direct_dependencies,
                });
            }
        }

        Ok(Resolution { artifacts })
    }

    fn name(&self) -> &'static str {
        "coursier"
    }
}

// ============================================================================
// Coordinate and URL helpers
// ============================================================================

struct CoursierCoordinate<'a> {
    // Keep the report's optional type and classifier between artifact and version.
    parts: Vec<&'a str>,
}

impl<'a> CoursierCoordinate<'a> {
    fn gav(&self) -> (&'a str, &'a str, &'a str) {
        (
            self.parts[0],
            self.parts[1],
            self.parts[self.parts.len() - 1],
        )
    }
}

fn parse_coordinate(coord: &str) -> Result<CoursierCoordinate<'_>> {
    let parts: Vec<&str> = coord.split(':').collect();
    if !(3..=5).contains(&parts.len()) || parts.contains(&"") {
        bail!(
            "Invalid Coursier coordinate (expected group:artifact[:type[:classifier]]:version): {coord}"
        );
    }
    Ok(CoursierCoordinate { parts })
}

/// Project a report coordinate to the current BUCK target lookup key.
pub fn normalized_coursier_coordinate(coord: &str) -> Option<String> {
    let (group, artifact, version) = parse_coordinate(coord).ok()?.gav();
    Some(format!("{group}:{artifact}:{version}"))
}

/// Validate that a URL uses an allowed scheme.
fn validate_url(url: &str) -> Result<()> {
    if url.starts_with("https://") || url.starts_with("http://") {
        Ok(())
    } else {
        bail!("Invalid URL scheme: {url}\nOnly http:// and https:// URLs are allowed for security")
    }
}

/// Generate Maven repository path for an artifact.
pub fn maven_path(group: &str, artifact: &str, version: &str, ext: &str) -> String {
    format!(
        "/{}/{}/{}/{}-{}.{}",
        group.replace('.', "/"),
        artifact,
        version,
        artifact,
        version,
        ext
    )
}

/// Generate full Maven URL for an artifact.
pub fn maven_url(repo: &str, group: &str, artifact: &str, version: &str, ext: &str) -> String {
    format!(
        "{}{}",
        repo.trim_end_matches('/'),
        maven_path(group, artifact, version, ext)
    )
}

// ============================================================================
// Checksum fetching
// ============================================================================

/// Fetch checksum from any configured repository (tries SHA256 first, then SHA1).
async fn fetch_checksum(
    group: &str,
    artifact: &str,
    version: &str,
    repos: &[String],
) -> Option<Checksum> {
    let path = maven_path(group, artifact, version, "jar");

    // Try SHA256 from each repo
    for repo in repos {
        let url = format!("{}{}.sha256", repo.trim_end_matches('/'), path);
        if let Some(hash) = fetch_hash(&url, 64).await {
            debug!("Found SHA256 for {group}:{artifact}:{version} from {repo}");
            return Some(Checksum {
                value: hash,
                is_sha256: true,
                repository: repo.clone(),
            });
        }
    }

    // Fallback to SHA1
    for repo in repos {
        let url = format!("{}{}.sha1", repo.trim_end_matches('/'), path);
        if let Some(hash) = fetch_hash(&url, 40).await {
            debug!("Found SHA1 for {group}:{artifact}:{version} from {repo}");
            return Some(Checksum {
                value: hash,
                is_sha256: false,
                repository: repo.clone(),
            });
        }
    }

    warn!("No checksum found for {group}:{artifact}:{version}");
    None
}

/// Fetch and validate a hash from URL.
async fn fetch_hash(url: &str, expected_len: usize) -> Option<String> {
    let text = fetch_text(url).await.ok()?;
    let hash = text.split_whitespace().next()?.trim();

    if hash.len() == expected_len && hash.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hash.to_string())
    } else {
        None
    }
}

// ============================================================================
// HTTP and utilities
// ============================================================================

fn find_in_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).find_map(|dir| {
            let p = dir.join(name);
            p.is_file().then_some(p)
        })
    })
}

async fn download_bytes(url: &str) -> Result<Vec<u8>> {
    let output = Command::new("curl")
        .args(["-fsSL", url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("Failed to execute curl for {url}"))?;

    if !output.status.success() {
        bail!(
            "Download failed for {url}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(output.stdout)
}

async fn fetch_text(url: &str) -> Result<String> {
    let output = Command::new("curl")
        .args(["-fsSL", "--max-time", "10", url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;

    if !output.status.success() {
        bail!("Failed to fetch {url}");
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn decompress_gzip(data: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .context("Failed to decompress gzip data")?;
    Ok(out)
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

/// Generate a simple unique identifier for temp files.
#[allow(clippy::cast_possible_truncation)]
fn uuid() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Guard that removes a temp file when dropped.
struct TempFileGuard<'a>(&'a std::path::Path);

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        if self.0.exists() {
            let _ = std::fs::remove_file(self.0);
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_maven_path() {
        assert_eq!(
            maven_path("org.jetbrains.kotlin", "kotlin-stdlib", "2.3.0", "jar"),
            "/org/jetbrains/kotlin/kotlin-stdlib/2.3.0/kotlin-stdlib-2.3.0.jar"
        );
    }

    #[test]
    fn test_maven_path_with_dots_in_artifact() {
        assert_eq!(
            maven_path(
                "com.fasterxml.jackson.core",
                "jackson-databind",
                "2.15.0",
                "jar"
            ),
            "/com/fasterxml/jackson/core/jackson-databind/2.15.0/jackson-databind-2.15.0.jar"
        );
    }

    #[test]
    fn test_maven_url() {
        assert_eq!(
            maven_url(
                "https://repo1.maven.org/maven2",
                "com.google.guava",
                "guava",
                "33.0.0-jre",
                "jar"
            ),
            "https://repo1.maven.org/maven2/com/google/guava/guava/33.0.0-jre/guava-33.0.0-jre.jar"
        );
    }

    #[test]
    fn test_maven_url_trailing_slash() {
        assert_eq!(
            maven_url(
                "https://repo1.maven.org/maven2/",
                "com.google.guava",
                "guava",
                "33.0.0-jre",
                "jar"
            ),
            "https://repo1.maven.org/maven2/com/google/guava/guava/33.0.0-jre/guava-33.0.0-jre.jar"
        );
    }

    #[test]
    fn test_parse_coordinate() {
        let coord = parse_coordinate("com.google.guava:guava:33.0.0-jre").unwrap();
        let (g, a, v) = coord.gav();
        assert_eq!(g, "com.google.guava");
        assert_eq!(a, "guava");
        assert_eq!(v, "33.0.0-jre");
    }

    #[test]
    fn test_parse_coordinate_with_type() {
        let coord = parse_coordinate("com.example:lib:jar:1.0").unwrap();
        let (g, a, v) = coord.gav();
        assert_eq!(g, "com.example");
        assert_eq!(a, "lib");
        assert_eq!(v, "1.0");
        assert_eq!(coord.parts[2], "jar");
    }

    #[test]
    fn test_parse_coordinate_with_classifier() {
        let coord = parse_coordinate(
            "io.netty:netty-transport-native-epoll:jar:linux-x86_64:4.1.100.Final",
        )
        .unwrap();
        let (g, a, v) = coord.gav();
        assert_eq!(g, "io.netty");
        assert_eq!(a, "netty-transport-native-epoll");
        assert_eq!(v, "4.1.100.Final");
        assert_eq!(coord.parts[2..4], ["jar", "linux-x86_64"]);
    }

    #[test]
    fn test_parse_coordinate_invalid() {
        assert!(parse_coordinate("invalid").is_err());
        assert!(parse_coordinate("group:artifact").is_err());
        assert!(parse_coordinate("group:artifact:jar:classifier:extra:1.0").is_err());
        assert!(parse_coordinate("group:artifact:jar:").is_err());
        assert!(parse_coordinate("").is_err());
    }

    #[test]
    fn test_validate_url_https() {
        assert!(validate_url("https://repo1.maven.org/maven2").is_ok());
    }

    #[test]
    fn test_validate_url_http() {
        assert!(validate_url("http://insecure-repo.example.com").is_ok());
    }

    #[test]
    fn test_validate_url_file_rejected() {
        assert!(validate_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn test_validate_url_ftp_rejected() {
        assert!(validate_url("ftp://example.com/file").is_err());
    }

    #[test]
    fn test_validate_url_no_scheme_rejected() {
        assert!(validate_url("repo1.maven.org/maven2").is_err());
    }

    #[test]
    fn test_sha256_hex() {
        let hash = sha256_hex(b"hello");
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
