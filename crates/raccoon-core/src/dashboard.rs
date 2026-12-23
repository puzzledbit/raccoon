//! Read-only overview. Candidate allocations are not estimates of free space.
use crate::{
    Session,
    config::Action,
    explore::{self, VolumeUsage},
    scan::ScanReport,
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Default, Serialize)]
pub struct Bucket {
    pub bytes: u64,
    pub count: usize,
}

#[derive(Debug, Serialize)]
pub struct Dashboard {
    pub volume: Option<VolumeUsage>,
    pub volume_error: Option<String>,
    pub ready: Bucket,
    pub review: Bucket,
    pub managed: Bucket,
    pub kept: Bucket,
    pub categories: BTreeMap<String, Bucket>,
    pub has_scan: bool,
    pub partial: bool,
}

impl Dashboard {
    pub fn read(
        session: &Session,
        report: Option<&ScanReport>,
        now: i64,
    ) -> Result<Self, crate::config::ConfigError> {
        let volume = explore::volume_usage(&session.env.home);
        let mut result = Self {
            volume: volume.as_ref().ok().copied(),
            volume_error: volume.err().map(|e| e.to_string()),
            ready: Bucket::default(),
            review: Bucket::default(),
            managed: Bucket::default(),
            kept: Bucket::default(),
            categories: BTreeMap::new(),
            has_scan: report.is_some(),
            partial: false,
        };
        if let Some(report) = report {
            result.partial = report.cancelled || !report.warnings.is_empty();
            let policy = session.policy()?;
            for item in &report.items {
                let bucket = if item.category.is_managed() {
                    &mut result.managed
                } else {
                    match policy.decide(item, now).action {
                        Action::Auto => &mut result.ready,
                        Action::Ask => &mut result.review,
                        Action::Never => &mut result.kept,
                    }
                };
                bucket.bytes = bucket.bytes.saturating_add(item.bytes);
                bucket.count += 1;
                let category = result
                    .categories
                    .entry(
                        serde_json::to_value(item.category)
                            .unwrap_or_default()
                            .as_str()
                            .unwrap_or("other")
                            .to_owned(),
                    )
                    .or_default();
                category.bytes = category.bytes.saturating_add(item.bytes);
                category.count += 1;
            }
        }
        Ok(result)
    }
}
