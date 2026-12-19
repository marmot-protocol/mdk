use crate::MarmotStatus;
use crate::types::draft::*;

#[test]
fn draft_attachment_checks_buffers_before_strings_and_copies_present_zero() {
    let mut input = MarmotMessageDraftAttachmentInput {
        id: std::ptr::null(),
        file_name: c"note".as_ptr(),
        media_type: c"audio/ogg".as_ptr(),
        plaintext: std::ptr::null(),
        plaintext_len: 1,
        dim: std::ptr::null(),
        thumbhash: std::ptr::null(),
        has_duration_seconds: 2,
        duration_seconds: 0.0,
        waveform_samples: std::ptr::null(),
        waveform_samples_len: 1,
    };
    for detail in [
        "plaintext was NULL with nonzero length",
        "scalar array was NULL with nonzero length",
    ] {
        assert!(matches!(
            unsafe { input.to_ffi() },
            Err(MarmotStatus::NullPointer)
        ));
        assert_eq!(crate::status::take_last_error().as_deref(), Some(detail));
        input.plaintext_len = 0;
    }
    input.id = c"recording".as_ptr();
    let samples = [0.125, 0.5];
    input.waveform_samples = samples.as_ptr();
    input.waveform_samples_len = samples.len();
    let attachment = unsafe { input.to_ffi() }.unwrap();
    assert_eq!(attachment.id, "recording");
    assert!(attachment.plaintext.is_empty());
    assert_eq!(attachment.waveform_samples, samples);
    assert_eq!(attachment.duration_seconds, Some(0.0));
}
