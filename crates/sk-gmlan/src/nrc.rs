// SPDX-License-Identifier: AGPL-3.0-only
//! Codes de réponse négative (NRC) GMLAN.
//!
//! Porté de `bk-uds::nrc` de bimmerkit (AGPL-3.0, commit 41dcddc). Les codes
//! et leurs noms sont ceux de la table ISO 14229-1 (annexe A.1), dont GMLAN
//! (GMW3110) n'utilise qu'un sous-ensemble — notamment `0x78`
//! requestCorrectlyReceived-ResponsePending, `0x37` requiredTimeDelayNotExpired
//! et `0x36` exceededNumberOfAttempts, importants pour l'accès sécurité
//! (cf. docs/SECURITY-ACCESS.md, hors de ce module). La liste des NRC GMLAN
//! figure dans la table de services publique Scapy `gm/gmlan.py` (GPL-2.0,
//! faits seulement) ; les valeurs numériques sont les mêmes qu'en ISO.

/// Code de réponse négative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nrc {
    GeneralReject,
    ServiceNotSupported,
    SubFunctionNotSupported,
    IncorrectMessageLengthOrInvalidFormat,
    ResponseTooLong,
    BusyRepeatRequest,
    ConditionsNotCorrect,
    RequestSequenceError,
    NoResponseFromSubnetComponent,
    FailurePreventsExecutionOfRequestedAction,
    RequestOutOfRange,
    SecurityAccessDenied,
    InvalidKey,
    ExceedNumberOfAttempts,
    RequiredTimeDelayNotExpired,
    UploadDownloadNotAccepted,
    TransferDataSuspended,
    GeneralProgrammingFailure,
    WrongBlockSequenceCounter,
    RequestCorrectlyReceivedResponsePending,
    SubFunctionNotSupportedInActiveSession,
    ServiceNotSupportedInActiveSession,
    RpmTooHigh,
    RpmTooLow,
    EngineIsRunning,
    EngineIsNotRunning,
    EngineRunTimeTooLow,
    TemperatureTooHigh,
    TemperatureTooLow,
    VehicleSpeedTooHigh,
    VehicleSpeedTooLow,
    ThrottlePedalTooHigh,
    ThrottlePedalTooLow,
    TransmissionRangeNotInNeutral,
    TransmissionRangeNotInGear,
    BrakeSwitchesNotClosed,
    ShifterLeverNotInPark,
    TorqueConverterClutchLocked,
    VoltageTooHigh,
    VoltageTooLow,
    /// Valeur réservée ou spécifique constructeur.
    Other(u8),
}

const TABLE: &[(u8, Nrc, &str)] = &[
    (0x10, Nrc::GeneralReject, "generalReject"),
    (0x11, Nrc::ServiceNotSupported, "serviceNotSupported"),
    (
        0x12,
        Nrc::SubFunctionNotSupported,
        "subFunctionNotSupported",
    ),
    (
        0x13,
        Nrc::IncorrectMessageLengthOrInvalidFormat,
        "incorrectMessageLengthOrInvalidFormat",
    ),
    (0x14, Nrc::ResponseTooLong, "responseTooLong"),
    (0x21, Nrc::BusyRepeatRequest, "busyRepeatRequest"),
    (0x22, Nrc::ConditionsNotCorrect, "conditionsNotCorrect"),
    (0x24, Nrc::RequestSequenceError, "requestSequenceError"),
    (
        0x25,
        Nrc::NoResponseFromSubnetComponent,
        "noResponseFromSubnetComponent",
    ),
    (
        0x26,
        Nrc::FailurePreventsExecutionOfRequestedAction,
        "failurePreventsExecutionOfRequestedAction",
    ),
    (0x31, Nrc::RequestOutOfRange, "requestOutOfRange"),
    (0x33, Nrc::SecurityAccessDenied, "securityAccessDenied"),
    (0x35, Nrc::InvalidKey, "invalidKey"),
    (
        0x36,
        Nrc::ExceedNumberOfAttempts,
        "exceededNumberOfAttempts",
    ),
    (
        0x37,
        Nrc::RequiredTimeDelayNotExpired,
        "requiredTimeDelayNotExpired",
    ),
    (
        0x70,
        Nrc::UploadDownloadNotAccepted,
        "uploadDownloadNotAccepted",
    ),
    (0x71, Nrc::TransferDataSuspended, "transferDataSuspended"),
    (
        0x72,
        Nrc::GeneralProgrammingFailure,
        "generalProgrammingFailure",
    ),
    (
        0x73,
        Nrc::WrongBlockSequenceCounter,
        "wrongBlockSequenceCounter",
    ),
    (
        0x78,
        Nrc::RequestCorrectlyReceivedResponsePending,
        "requestCorrectlyReceived-ResponsePending",
    ),
    (
        0x7E,
        Nrc::SubFunctionNotSupportedInActiveSession,
        "subFunctionNotSupportedInActiveSession",
    ),
    (
        0x7F,
        Nrc::ServiceNotSupportedInActiveSession,
        "serviceNotSupportedInActiveSession",
    ),
    (0x81, Nrc::RpmTooHigh, "rpmTooHigh"),
    (0x82, Nrc::RpmTooLow, "rpmTooLow"),
    (0x83, Nrc::EngineIsRunning, "engineIsRunning"),
    (0x84, Nrc::EngineIsNotRunning, "engineIsNotRunning"),
    (0x85, Nrc::EngineRunTimeTooLow, "engineRunTimeTooLow"),
    (0x86, Nrc::TemperatureTooHigh, "temperatureTooHigh"),
    (0x87, Nrc::TemperatureTooLow, "temperatureTooLow"),
    (0x88, Nrc::VehicleSpeedTooHigh, "vehicleSpeedTooHigh"),
    (0x89, Nrc::VehicleSpeedTooLow, "vehicleSpeedTooLow"),
    (0x8A, Nrc::ThrottlePedalTooHigh, "throttle/PedalTooHigh"),
    (0x8B, Nrc::ThrottlePedalTooLow, "throttle/PedalTooLow"),
    (
        0x8C,
        Nrc::TransmissionRangeNotInNeutral,
        "transmissionRangeNotInNeutral",
    ),
    (
        0x8D,
        Nrc::TransmissionRangeNotInGear,
        "transmissionRangeNotInGear",
    ),
    (
        0x8F,
        Nrc::BrakeSwitchesNotClosed,
        "brakeSwitch(es)NotClosed",
    ),
    (0x90, Nrc::ShifterLeverNotInPark, "shifterLeverNotInPark"),
    (
        0x91,
        Nrc::TorqueConverterClutchLocked,
        "torqueConverterClutchLocked",
    ),
    (0x92, Nrc::VoltageTooHigh, "voltageTooHigh"),
    (0x93, Nrc::VoltageTooLow, "voltageTooLow"),
];

impl Nrc {
    pub fn from_u8(code: u8) -> Self {
        TABLE
            .iter()
            .find(|(c, _, _)| *c == code)
            .map(|(_, n, _)| *n)
            .unwrap_or(Nrc::Other(code))
    }

    pub fn code(self) -> u8 {
        match self {
            Nrc::Other(c) => c,
            n => TABLE
                .iter()
                .find(|(_, v, _)| *v == n)
                .map(|(c, _, _)| *c)
                .expect("every named variant is in TABLE"),
        }
    }

    /// Nom ISO (camelCase, tel qu'écrit dans la norme).
    pub fn name(self) -> &'static str {
        match self {
            Nrc::Other(c) if (0x38..=0x4F).contains(&c) => "reservedByExtendedDataLinkSecurity",
            Nrc::Other(c) if (0xF0..=0xFE).contains(&c) => "vehicleManufacturerSpecific",
            Nrc::Other(_) => "reserved/unknown",
            n => TABLE
                .iter()
                .find(|(_, v, _)| *v == n)
                .map(|(_, _, s)| *s)
                .expect("every named variant is in TABLE"),
        }
    }

    /// Vrai pour `0x78` (requestCorrectlyReceived-ResponsePending) : le client
    /// doit continuer d'attendre la réponse finale.
    pub fn is_response_pending(self) -> bool {
        matches!(self, Nrc::RequestCorrectlyReceivedResponsePending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_every_byte() {
        for b in 0..=255u8 {
            assert_eq!(Nrc::from_u8(b).code(), b);
        }
    }

    #[test]
    fn names_and_pending() {
        assert_eq!(Nrc::from_u8(0x31), Nrc::RequestOutOfRange);
        assert_eq!(Nrc::from_u8(0x31).name(), "requestOutOfRange");
        assert_eq!(Nrc::from_u8(0x36).name(), "exceededNumberOfAttempts");
        assert_eq!(Nrc::from_u8(0x37).name(), "requiredTimeDelayNotExpired");
        assert!(Nrc::from_u8(0x78).is_response_pending());
        assert!(!Nrc::from_u8(0x33).is_response_pending());
        assert_eq!(Nrc::from_u8(0xF5).name(), "vehicleManufacturerSpecific");
        assert_eq!(Nrc::from_u8(0x01), Nrc::Other(0x01));
    }
}
