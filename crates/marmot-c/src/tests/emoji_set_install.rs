use crate::MarmotStatus;
use crate::emoji_set_install::*;
use crate::types::emoji_set::MarmotEmojiSetInstallProgress;

use crate::status::take_last_error;

#[test]
fn null_emoji_set_install_control_records_error_detail() {
    let expect_detail = |status: MarmotStatus| {
        assert_eq!(status, MarmotStatus::NullPointer);
        assert_eq!(
            take_last_error().as_deref(),
            Some("emoji set install control was NULL")
        );
    };
    let null = std::ptr::null();
    let mut cancelled = 0u8;
    // Plain integers, so all-zero is a valid value.
    let mut progress: MarmotEmojiSetInstallProgress = unsafe { std::mem::zeroed() };
    unsafe {
        expect_detail(marmot_emoji_set_install_control_cancel(null));
        expect_detail(marmot_emoji_set_install_control_is_cancelled(
            null,
            &mut cancelled,
        ));
        expect_detail(marmot_emoji_set_install_control_progress(
            null,
            &mut progress,
        ));
    }
}
