//! Pluggable dependency resolver backends.

mod coursier;

pub use coursier::{CoursierResolver, maven_url, normalized_coursier_coordinate};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::config::Config;

/// A resolved artifact with metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedArtifact {
    /// Maven group ID.
    pub group_id: String,

    /// Maven artifact ID.
    pub artifact_id: String,

    /// Version string.
    pub version: String,

    /// SHA256 checksum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,

    /// SHA1 checksum (fallback).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,

    /// Repository URL where artifact was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,

    /// Direct dependency coordinates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
}

impl ResolvedArtifact {
    /// Get the Maven coordinate string.
    pub fn coordinate(&self) -> String {
        format!("{}:{}:{}", self.group_id, self.artifact_id, self.version)
    }

    /// Get the JAR filename.
    pub fn filename(&self) -> String {
        format!("{}-{}.jar", self.artifact_id, self.version)
    }

    /// Convert to a valid Buck target name (includes version for uniqueness).
    pub fn target_name(&self) -> String {
        format!(
            "{}_{}",
            self.artifact_id.replace(['-', '.'], "_"),
            self.version.replace(['-', '.'], "_")
        )
    }

    /// Get clean alias name (without version).
    pub fn alias_name(&self) -> String {
        self.artifact_id.replace(['-', '.'], "_")
    }
}

/// Resolution result containing all resolved artifacts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Resolution {
    /// All resolved artifacts (including transitive).
    pub artifacts: Vec<ResolvedArtifact>,
}

/// Trait for pluggable resolver backends.
#[async_trait]
pub trait Resolver: Send + Sync {
    /// Resolve dependencies from the given configuration.
    async fn resolve(&self, config: &Config) -> anyhow::Result<Resolution>;

    /// Get the resolver backend name.
    #[allow(dead_code)]
    fn name(&self) -> &'static str;
}
