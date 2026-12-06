// SPDX-License-Identifier: AGPL-3.0-only
//! Pont entre la sauvegarde de `sk-coding` et le bus : un
//! [`sk_coding::backup::EcuReader`] adossé à un [`sk_gmlan::GmlanClient`].
//!
//! `sk-coding` lit le calculateur **uniquement** à travers le trait injecté
//! [`EcuReader`], de sorte qu'elle ne dépende ni de `sk-transport` ni de
//! `sk-gmlan`. Ce pont vit donc ici, dans `sk-write`, et branche le vrai
//! transport GMLAN : la sauvegarde vérifiée exigée avant toute écriture peut
//! ainsi relire la voiture sans que `sk-coding` connaisse le bus.
//!
//! # Convention des jobs
//!
//! Un [`ReadJob`] porte un nom (étiquette, p. ex. `vin`) et une chaîne
//! d'arguments interprétée ici comme **les octets hexadécimaux de la requête
//! GMLAN** à émettre (p. ex. `"1A 90"`). Le pont envoie ces octets via
//! [`GmlanClient::request`] et rend l'unique échange capturé. Cette
//! indirection garde le pont agnostique du service : il « rejoue » des octets,
//! sans qu'on ajoute de constructeur d'écriture à `sk-gmlan`. Seules des
//! **lectures** doivent être confiées au pont (le périmètre de sauvegarde est
//! la lecture d'état) ; une réponse négative est de toute façon rejetée par
//! `sk_coding::backup::capture_bytes` et n'est jamais enregistrée comme état.

use sk_coding::backup::{Capture, EcuReader, RawExchange, ReadError, ReadJob};
use sk_gmlan::{addr, GmlanClient};
use sk_transport::{Bus, CanLink, IsoTpChannel};

/// Lecteur d'état d'un module GMLAN pour la sauvegarde, adossé à un lien CAN.
///
/// Détient un emprunt mutable du lien et l'adressage **physique** du module ;
/// chaque lecture ouvre le bus, construit un canal ISO-TP et un
/// [`GmlanClient`] éphémères, émet la requête du job et capture l'échange.
pub struct GmlanEcuReader<'a, L: CanLink + ?Sized> {
    link: &'a mut L,
    bus: Bus,
    request_id: u16,
    response_id: u16,
}

impl<'a, L: CanLink + ?Sized> GmlanEcuReader<'a, L> {
    /// Pont vers le module adressé physiquement par `request_id` → `response_id`
    /// sur `bus`.
    pub fn new(link: &'a mut L, bus: Bus, request_id: u16, response_id: u16) -> Self {
        Self {
            link,
            bus,
            request_id,
            response_id,
        }
    }
}

/// Décode une chaîne hexadécimale (espaces ignorés) en octets, p. ex.
/// `"1A 90"` → `[0x1A, 0x90]`. Erreur si un caractère n'est pas hexadécimal ou
/// si le nombre de chiffres est impair.
fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.len() % 2 != 0 {
        return Err(format!("odd number of hex digits in \"{s}\""));
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit in \"{s}\""))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit in \"{s}\""))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

impl<L: CanLink + ?Sized> EcuReader for GmlanEcuReader<'_, L> {
    fn read(&mut self, ecu: u8, job: &ReadJob) -> Result<Capture, ReadError> {
        let request = parse_hex(&job.args).map_err(|message| ReadError {
            job: job.name.clone(),
            message,
        })?;
        if request.is_empty() {
            return Err(ReadError {
                job: job.name.clone(),
                message: "empty request bytes".into(),
            });
        }
        self.link.open(self.bus).map_err(|e| ReadError {
            job: job.name.clone(),
            message: e.to_string(),
        })?;
        let cfg = addr::physical(self.bus, self.request_id, self.response_id);
        let mut client = GmlanClient::new(IsoTpChannel::new(&mut *self.link, cfg));
        // `request` renvoie la réponse finale (positive OU négative hors 0x78).
        // Une réponse négative revient donc en `Ok` ici et sera rejetée par
        // `capture_bytes` : on ne la transforme pas en `ReadError` (qui
        // signalerait une panne de lecture, pas un refus du module).
        match client.request(&request) {
            Ok(response) => Ok(Capture {
                job: job.name.clone(),
                args: job.args.clone(),
                exchanges: vec![RawExchange {
                    ecu,
                    request,
                    response: Some(response),
                }],
                results: serde_json::json!({ "request": job.args }),
            }),
            Err(e) => Err(ReadError {
                job: job.name.clone(),
                message: e.to_string(),
            }),
        }
    }
}

/// Job de sauvegarde « identité » : lit le VIN (DID 0x90) par `1A 90`.
///
/// Instantané **stable** du module (le VIN ne change pas en effaçant les
/// défauts) : il sert d'ancrage vérifié par relecture avant l'écriture
/// (doctrine `WriteGuard`). L'instantané **volatil** des défauts effacés est,
/// lui, consigné dans le `ClearReport` (voir [`crate::clear`]).
pub fn identity_snapshot_job() -> ReadJob {
    ReadJob::new("vin", "1A 90")
}

/// Job de sauvegarde « défauts » : lit les DTC par `A9 80 FF`
/// (ReadDiagnosticInformation, masque d'état complet).
///
/// Utilisable quand le module gère `0xA9` (confirmé Trionic 8 ; pour l'EDC16C39
/// `TODO(verify-on-car)`) : la liste de défauts devient alors une entrée du lot
/// de sauvegarde avant l'effacement.
pub fn dtc_snapshot_job() -> ReadJob {
    ReadJob::new("dtc", "A9 80 FF")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_ignoring_spaces() {
        assert_eq!(parse_hex("1A 90").unwrap(), vec![0x1A, 0x90]);
        assert_eq!(parse_hex("a98 0ff").unwrap(), vec![0xA9, 0x80, 0xFF]);
        assert_eq!(parse_hex("").unwrap(), Vec::<u8>::new());
        assert!(parse_hex("1A9").is_err());
        assert!(parse_hex("ZZ").is_err());
    }

    #[test]
    fn snapshot_jobs_carry_expected_requests() {
        assert_eq!(
            parse_hex(&identity_snapshot_job().args).unwrap(),
            vec![0x1A, 0x90]
        );
        assert_eq!(
            parse_hex(&dtc_snapshot_job().args).unwrap(),
            vec![0xA9, 0x80, 0xFF]
        );
    }
}
