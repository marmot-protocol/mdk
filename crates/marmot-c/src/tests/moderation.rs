use crate::CEnum;
use crate::memory::{audit, boxed};
use crate::types::moderation::*;
use marmot_uniffi::{
    ContentReportFfi, ContentReportPageFfi, ModerationReportOutcomeFfi, ReportDismissalFfi,
    ReportDismissalPageFfi, ReportReasonFfi,
};
#[test]
fn individual_report_and_label_pages_deep_free() {
    let _guard = audit::test_lock();
    let before = audit::live_allocations();
    assert!(MarmotReportReason::from_c(u32::MAX).is_err());
    let reports = boxed(MarmotContentReportPage::from(ContentReportPageFfi {
        next_cursor: Some("cursor".into()),
        reports: vec![ContentReportFfi {
            report_id_hex: "report".into(),
            message_id_hex: "message".into(),
            message_author: "author".into(),
            reporter: "reporter".into(),
            reason: ReportReasonFfi::Other,
            explanation: "details".into(),
            reported_at: 1,
            dismissed: true,
        }],
    }));
    let labels = boxed(MarmotReportDismissalPage::from(ReportDismissalPageFfi {
        next_cursor: Some("cursor".into()),
        labels: vec![ReportDismissalFfi {
            event_id_hex: "label".into(),
            admin: "admin".into(),
            explanation: "reviewed".into(),
            created_at: 2,
        }],
    }));
    assert!(MarmotModerationReportOrigin::from_c(2).is_err());
    let outcome = boxed(MarmotModerationReportOutcome::from(
        ModerationReportOutcomeFfi {
            report_id: "0".repeat(32),
            accept_disposition:
                marmot_uniffi::conversions::SendAcceptDispositionFfi::AcceptedPending,
        },
    ));
    unsafe {
        marmot_moderation_report_outcome_free(outcome);
        marmot_moderation_report_outcome_free(std::ptr::null_mut());
        marmot_content_report_page_free(reports);
        marmot_report_dismissal_page_free(labels);
        marmot_content_report_page_free(std::ptr::null_mut());
        marmot_report_dismissal_page_free(std::ptr::null_mut());
    }
    assert_eq!(audit::live_allocations(), before);
}
