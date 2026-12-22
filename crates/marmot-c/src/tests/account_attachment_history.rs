use crate::MarmotStatus;
use crate::account_attachment_history::*;
#[test]
fn version_comparison_clears_stale_output_on_invalid_handles() {
    let mut output = u32::MAX;
    assert_eq!(
        unsafe {
            marmot_account_attachment_version_change_since(
                std::ptr::null(),
                std::ptr::null(),
                &mut output,
            )
        },
        MarmotStatus::NullPointer
    );
    assert_eq!(output, 0);
}
#[test]
fn rejects_null_output_before_touching_inputs_and_bounds_borrowed_arrays() {
    assert_eq!(
        unsafe {
            marmot_account_attachment_history_page(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                50,
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        },
        MarmotStatus::NullPointer
    );
    assert_eq!(
        crate::status::take_last_error().as_deref(),
        Some("out-pointer argument was NULL")
    );
    let input = MarmotAccountAttachmentQuery {
        groups: std::ptr::null(),
        groups_len: 101,
        senders: std::ptr::null(),
        senders_len: 0,
        has_min_timeline_at: 0,
        min_timeline_at: 0,
        has_max_timeline_at: 0,
        max_timeline_at: 0,
    };
    assert!(matches!(
        unsafe { input.to_ffi() },
        Err(MarmotStatus::InvalidArgument)
    ));
}
