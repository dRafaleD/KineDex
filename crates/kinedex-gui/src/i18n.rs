use kinedex_orchestrator::AnalysisStage;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lang {
    #[default]
    Tr,
    En,
}

pub fn t<'a>(lang: Lang, tr: &'a str, en: &'a str) -> &'a str {
    match lang {
        Lang::Tr => tr,
        Lang::En => en,
    }
}

pub fn stage_label(lang: Lang, stage: AnalysisStage) -> &'static str {
    match (lang, stage) {
        (Lang::Tr, _) => stage.label(),
        (Lang::En, AnalysisStage::HashingSample) => "Computing sample SHA-256",
        (Lang::En, AnalysisStage::RestoringSnapshot) => "Restoring clean VM snapshot",
        (Lang::En, AnalysisStage::StartingNetworkSink) => "Starting isolated network sinkhole",
        (Lang::En, AnalysisStage::StartingVm) => "Starting virtual machine",
        (Lang::En, AnalysisStage::WaitingForAgent) => "Waiting for guest agent handshake",
        (Lang::En, AnalysisStage::ExecutingSample) => "Executing sample inside VM",
        (Lang::En, AnalysisStage::StoppingVm) => "Stopping VM and reverting snapshot",
        (Lang::En, AnalysisStage::ExportingCapture) => "Exporting VespDex v1 capture",
        (Lang::En, AnalysisStage::Completed) => "Analysis completed",
    }
}

pub fn verdict_label(lang: Lang, score: u8) -> &'static str {
    match (lang, score) {
        (Lang::Tr, 70..=100) => "Yüksek Riskli / Şüpheli Davranış",
        (Lang::Tr, 35..=69) => "Orta Riskli / İncelenmeli",
        (Lang::Tr, 1..=34) => "Düşük Riskli Sinyal",
        (Lang::Tr, _) => "Belirgin Kötücül Sinyal Yok",
        (Lang::En, 70..=100) => "High Risk / Suspicious Behavior",
        (Lang::En, 35..=69) => "Medium Risk / Needs Review",
        (Lang::En, 1..=34) => "Low Risk Signal",
        (Lang::En, _) => "No Clear Malicious Signal",
    }
}
