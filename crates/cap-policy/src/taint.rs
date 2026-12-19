use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintLabel {
    UntrustedExternalHttp,
    UntrustedWorkspaceDoc,
    PromptInjectionSuspected,
    SensitiveDataRead,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionTaintState {
    labels: BTreeSet<TaintLabel>,
    sources: Vec<String>,
}

impl SessionTaintState {
    pub fn add(&mut self, label: TaintLabel, source: impl Into<String>) {
        self.labels.insert(label);
        let s = source.into();
        if !self.sources.contains(&s) {
            self.sources.push(s);
        }
    }

    pub fn is_tainted(&self) -> bool {
        !self.labels.is_empty()
    }

    pub fn has(&self, label: TaintLabel) -> bool {
        self.labels.contains(&label)
    }

    pub fn labels(&self) -> Vec<TaintLabel> {
        self.labels.iter().copied().collect()
    }

    pub fn sources(&self) -> &[String] {
        &self.sources
    }
}
