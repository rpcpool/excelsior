//! Alerts and `KeyUpdate`s: the bytes sent, and every malformed alert refused.

use super::*;

#[test]
fn a_key_update_is_its_type_its_length_and_the_request() {
    assert_eq!(KeyUpdate::NotRequested.message(), [24, 0, 0, 1, 0]);
    assert_eq!(KeyUpdate::Requested.message(), [24, 0, 0, 1, 1]);
}

#[test]
fn close_notify_is_a_warning() {
    assert_eq!(CLOSE_NOTIFY_ALERT, [1, 0]);
    assert_eq!(
        Alert::parse(&CLOSE_NOTIFY_ALERT),
        Ok(Alert {
            level: AlertLevel::Warning,
            description: AlertDescription::CloseNotify,
        })
    );
}

#[test]
fn every_alert_is_read_whatever_its_level() {
    for (bytes, level, description) in [
        ([1, 90], AlertLevel::Warning, AlertDescription::UserCanceled),
        ([2, 40], AlertLevel::Fatal, AlertDescription::Other(40)),
        ([2, 0], AlertLevel::Fatal, AlertDescription::CloseNotify),
        (
            [0, 0],
            AlertLevel::Unknown(0),
            AlertDescription::CloseNotify,
        ),
        (
            [255, 255],
            AlertLevel::Unknown(255),
            AlertDescription::Other(255),
        ),
    ] {
        assert_eq!(Alert::parse(&bytes), Ok(Alert { level, description }));
    }
}

#[test]
fn an_alert_of_another_length_is_refused() {
    for bytes in [[].as_slice(), &[1], &[1, 0, 0], &[1, 0, 1, 0]] {
        assert_eq!(
            Alert::parse(bytes),
            Err(MessageError::AlertLen(bytes.len()))
        );
    }
}
