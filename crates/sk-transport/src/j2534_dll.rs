// SPDX-License-Identifier: MPL-2.0
//! Backend J2534 **réel et universel** : implémente le trait
//! [`crate::PassThru`] en chargeant au runtime une **DLL J2534-1 04.04**
//! fournie par le fabricant de l'adaptateur (voie B de
//! docs/PHASE-0-RECHERCHE.md §5). But : parler à n'importe quel passthru
//! homologué J2534 branché sur la prise OBD, pas seulement le Chipsoft.
//!
//! ## Deux parties nettement séparées
//!
//! - **Pure, multi-plateforme, testée sans matériel** : la structure C
//!   [`PassThruMsgC`], les conversions [`to_c`]/[`from_c`], la cartographie
//!   d'erreur [`map_status`] et la sélection d'appareil [`select_device`].
//!   C'est le cœur vérifiable sur l'hôte x86_64, sans câble.
//! - **Vivante, derrière `#[cfg(windows)]`** : [`enumerate_installed`] (lecture
//!   du registre), [`DllPassThru`] et ses appels FFI. Seule cette partie exige
//!   un adaptateur réel sur une vraie voiture.
//!
//! ## Format des données CAN
//!
//! L'ID CAN est **déjà** préfixé sur 4 octets big-endian dans
//! [`crate::PassThruMsg::data`] par [`crate::J2534Link`] (voir le doc de
//! `PassThruMsg`). Ce backend **ne ré-encode rien** : il recopie simplement
//! `data` ↔ le tampon de la structure C selon `data_size`.
//!
//! ## DLL 32 bits
//!
//! Beaucoup de DLL J2534 (dont celle du Chipsoft) sont **32 bits** : un
//! process 64 bits ne peut pas les charger via `LoadLibrary` (erreur 193,
//! `%1 n'est pas une application Win32 valide`). Pour viser une telle DLL, il
//! faut **construire le binaire saabkit en cible `i686-pc-windows-gnu`** (ou
//! `-msvc`). On NE change PAS la cible par défaut du workspace : c'est une
//! note d'emploi.
//! TODO(verify-on-car) : confirmer, câble en main, qu'une DLL Chipsoft 32 bits
//! se charge bien depuis un binaire i686 (non prouvé).
//!
//! ## Chargement de la DLL et ordre de `Drop`
//!
//! [`DllPassThru`] **garde la [`libloading::Library`] vivante** tant que
//! l'appareil est ouvert : les pointeurs de fonction résolus ne sont valides
//! que pendant que la DLL est chargée. La fermeture propre repose sur l'ordre
//! de `Drop` : [`crate::J2534Link`] possède le `DllPassThru` ; le `Drop` de
//! `J2534Link` appelle `disconnect`/`close` via le trait **avant** que les
//! champs de `DllPassThru` (dont la `Library`) ne soient détruits (les champs
//! sont détruits dans l'ordre de déclaration, la `Library` en dernier). La
//! DLL n'est donc déchargée qu'après le dernier appel J2534.
//!
//! Ce module n'ajoute **aucune garde de lecture seule** : c'est un transport
//! (lecture/écriture de trames CAN brutes) ; le `WriteGuard` vit plus haut
//! (sk-coding / sk-session).

use crate::{Error, PassThruMsg, Result};

// ----------------------------------------------------------------------------
// Constantes J2534-1 04.04 (partie pure)
// ----------------------------------------------------------------------------

/// Capacité du tampon `data` de `PASSTHRU_MSG`, en octets.
///
/// Source : SAE J2534-1 04.04, définition de `PASSTHRU_MSG`
/// (`unsigned char Data[4128]`). Confirmé par la crate `j2534_rust` 1.5.0
/// (`PASSTHRU_MSG { data: [u8; 4128] }`).
pub const MAX_DATA_LEN: usize = 4128;

/// `STATUS_NOERROR` : succès d'un appel PassThru.
///
/// Source : SAE J2534-1 04.04, codes retour (`STATUS_NOERROR = 0x00`).
pub const STATUS_NOERROR: i32 = 0x00;

/// `ERR_TIMEOUT` : aucun message reçu dans le délai (lecture vide, pas une
/// erreur de fond).
///
/// Source : SAE J2534-1 04.04, codes retour (`ERR_TIMEOUT = 0x09`). Confirmé
/// par `j2534_rust` 1.5.0 (`PassthruError::ERR_TIMEOUT = 0x09`).
pub const ERR_TIMEOUT: i32 = 0x09;

/// `ERR_BUFFER_EMPTY` : rien à lire dans le tampon (lecture vide, pas une
/// erreur de fond).
///
/// Source : SAE J2534-1 04.04, codes retour (`ERR_BUFFER_EMPTY = 0x10`).
/// Confirmé par `j2534_rust` 1.5.0 (`PassthruError::ERR_BUFFER_EMPTY = 0x10`).
pub const ERR_BUFFER_EMPTY: i32 = 0x10;

/// `PASS_FILTER` : type de filtre « laisser passer » pour
/// `PassThruStartMsgFilter`.
///
/// Source : SAE J2534-1 04.04, `FilterType` (`PASS_FILTER = 0x00000001`).
/// Confirmé par `j2534_rust` 1.5.0 (`FilterType::PASS_FILTER = 1`).
pub const PASS_FILTER: u32 = 0x0000_0001;

// ----------------------------------------------------------------------------
// Cartographie d'erreur pure
// ----------------------------------------------------------------------------

/// Résultat « non-erreur » d'un appel PassThru, tel que classé par
/// [`map_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum J2534Status {
    /// `STATUS_NOERROR` : l'appel a réussi.
    Ok,
    /// « Rien à lire » (`ERR_TIMEOUT` ou `ERR_BUFFER_EMPTY`) : ce n'est pas une
    /// erreur. [`crate::J2534Link::recv`] traduit le vide en
    /// [`Error::Timeout`] ; ce backend rend un lot vide.
    Empty,
}

/// Convertit un code retour J2534 en [`J2534Status`], ou en [`Error::Backend`].
///
/// - `STATUS_NOERROR (0x00)` → [`J2534Status::Ok`] ;
/// - `ERR_TIMEOUT (0x09)` / `ERR_BUFFER_EMPTY (0x10)` → [`J2534Status::Empty`]
///   (cas « vide », **pas** une erreur) ;
/// - tout autre code → [`Error::Backend`] incluant le code numérique **et** le
///   texte `last_error` (récupéré via `PassThruGetLastError`).
///
/// Fonction pure, testée. Source des valeurs : SAE J2534-1 04.04.
pub fn map_status(code: i32, last_error: &str) -> Result<J2534Status> {
    match code {
        STATUS_NOERROR => Ok(J2534Status::Ok),
        ERR_TIMEOUT | ERR_BUFFER_EMPTY => Ok(J2534Status::Empty),
        other => Err(Error::Backend(format!(
            "J2534 error {other:#04x} ({other}): {last_error}"
        ))),
    }
}

/// Décision à prendre sur le résultat d'un `PassThruReadMsgs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOutcome {
    /// Convertir les `n` premières structures du lot (`n` peut valoir 0).
    Convert(usize),
    /// Rien à lire (tampon vide) : rendre un lot vide, **sans** convertir.
    Empty,
    /// Erreur de fond : l'appelant construit une [`Error::Backend`] enrichie du
    /// texte `PassThruGetLastError`.
    Backend,
}

/// Interprète le code retour de `PassThruReadMsgs`, séparément de `map_status`.
///
/// Point crucial, source SAE J2534-1 04.04 : `ERR_TIMEOUT` signifie « le délai
/// a expiré avant d'avoir lu le nombre de messages demandé » — **des messages
/// ont pu être lus** et écrits dans le tampon, avec `*pNumMsgs` mis au nombre
/// réellement lu. Les fusionner avec `ERR_BUFFER_EMPTY` en « vide » jetterait
/// une lecture partielle (fatal à une réponse ISO-TP qui n'emplit pas le lot).
///
/// - `STATUS_NOERROR` **ou** `ERR_TIMEOUT` → `Convert(min(num, batch_len))`
///   (peut valoir 0, ce qui est correct : un timeout sans message lu) ;
/// - `ERR_BUFFER_EMPTY` → `Empty` : chemin « zéro » sûr, on ne convertit
///   **jamais** `num` ici (une DLL pourrait ne pas remettre `num` à 0 et on
///   fabriquerait de fausses trames `data_size = 0`) ;
/// - sinon → `Backend`.
///
/// Fonction pure, testée (verrouille la régression sans matériel).
pub fn interpret_read(code: i32, num: u32, batch_len: usize) -> ReadOutcome {
    match code {
        STATUS_NOERROR | ERR_TIMEOUT => ReadOutcome::Convert((num as usize).min(batch_len)),
        ERR_BUFFER_EMPTY => ReadOutcome::Empty,
        _ => ReadOutcome::Backend,
    }
}

// ----------------------------------------------------------------------------
// Sélection d'appareil pure
// ----------------------------------------------------------------------------

/// Un appareil J2534 déclaré dans le registre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct J2534Device {
    /// Nom lisible (valeur `Name` du registre), p. ex. « Chipsoft J2534 ».
    pub name: String,
    /// Chemin de la DLL à charger (valeur `FunctionLibrary` du registre).
    pub function_library: String,
}

/// Choisit un appareil dans `candidates`.
///
/// - Si `preferred` est fourni et qu'un appareil porte ce `name` (comparaison
///   insensible à la casse, comme la sélection de module du CLI), il est choisi.
/// - Sinon, le **premier** de la liste.
/// - Liste vide → [`Error::Backend`] (« aucun appareil J2534 installé »).
///
/// Fonction pure, testée.
pub fn select_device<'a>(
    candidates: &'a [J2534Device],
    preferred: Option<&str>,
) -> Result<&'a J2534Device> {
    if candidates.is_empty() {
        return Err(Error::Backend(
            "no J2534 device installed (empty PassThruSupport.04.04 registry)".into(),
        ));
    }
    if let Some(want) = preferred {
        if let Some(dev) = candidates
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(want))
        {
            return Ok(dev);
        }
        return Err(Error::Backend(format!(
            "no J2534 device named {want:?} (available: {})",
            candidates
                .iter()
                .map(|d| d.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    Ok(&candidates[0])
}

// ----------------------------------------------------------------------------
// Structure C PASSTHRU_MSG et conversions pures
// ----------------------------------------------------------------------------

/// `PASSTHRU_MSG` de SAE J2534-1 04.04, disposition mémoire exacte.
///
/// Ordre et types des champs d'après SAE J2534-1 04.04 (`typedef struct`),
/// confirmés par `j2534_rust` 1.5.0 :
/// `ProtocolID, RxStatus, TxFlags, Timestamp, DataSize, ExtraDataIndex,
/// Data[4128]`. Tous les entiers sont des `unsigned long` 32 bits.
/// `DataSize` donne le **nombre d'octets valides** dans `data`.
#[repr(C)]
pub struct PassThruMsgC {
    /// `ProtocolID` : protocole du canal (CAN, SW_CAN_PS…).
    pub protocol_id: u32,
    /// `RxStatus` : état de réception (renseigné par l'appareil à la lecture).
    pub rx_status: u32,
    /// `TxFlags` : drapeaux d'émission (positionnés à l'écriture).
    pub tx_flags: u32,
    /// `Timestamp` : horodatage de réception en microsecondes (appareil).
    pub timestamp: u32,
    /// `DataSize` : nombre d'octets valides dans `data` (0..=4128).
    pub data_size: u32,
    /// `ExtraDataIndex` : index du premier octet « extra » (p. ex. octets de
    /// statut après la charge utile). Non interprété ici.
    pub extra_data_index: u32,
    /// `Data` : tampon fixe ; seuls les `data_size` premiers octets comptent.
    pub data: [u8; MAX_DATA_LEN],
}

impl PassThruMsgC {
    /// Structure entièrement à zéro (le tampon `data` ne peut pas dériver
    /// `Default` pour `[u8; 4128]`).
    pub fn zeroed() -> Self {
        Self {
            protocol_id: 0,
            rx_status: 0,
            tx_flags: 0,
            timestamp: 0,
            data_size: 0,
            extra_data_index: 0,
            data: [0u8; MAX_DATA_LEN],
        }
    }
}

/// Construit un [`PassThruMsgC`] à partir d'un [`PassThruMsg`] saabkit.
///
/// Recopie `msg.data` dans le tampon fixe et pose `data_size = msg.data.len()`.
/// **Ne ré-encode rien** : l'ID CAN est déjà préfixé dans `msg.data`.
///
/// Erreur ([`Error::Malformed`]) : `data` de plus de [`MAX_DATA_LEN`] octets.
/// Ne panique jamais, n'écrit jamais hors du tampon.
pub fn to_c(msg: &PassThruMsg) -> Result<PassThruMsgC> {
    if msg.data.len() > MAX_DATA_LEN {
        return Err(Error::Malformed(format!(
            "PassThru message of {} bytes (> {MAX_DATA_LEN})",
            msg.data.len()
        )));
    }
    let mut c = PassThruMsgC::zeroed();
    c.protocol_id = msg.protocol_id;
    c.tx_flags = msg.tx_flags;
    c.rx_status = msg.rx_status;
    c.data_size = msg.data.len() as u32;
    c.data[..msg.data.len()].copy_from_slice(&msg.data);
    Ok(c)
}

/// Construit un [`PassThruMsg`] saabkit à partir d'un [`PassThruMsgC`] reçu.
///
/// Recopie les `data_size` premiers octets du tampon. **Ne décode rien** :
/// l'ID CAN reste préfixé dans `data`.
///
/// Erreur ([`Error::Malformed`]) : `data_size` incohérent (> [`MAX_DATA_LEN`],
/// donc au-delà de la capacité du tampon). Ne panique jamais, ne lit jamais
/// hors bornes.
pub fn from_c(c: &PassThruMsgC) -> Result<PassThruMsg> {
    let n = c.data_size as usize;
    if n > MAX_DATA_LEN {
        return Err(Error::Malformed(format!(
            "PassThru data_size {n} out of buffer ({MAX_DATA_LEN})"
        )));
    }
    Ok(PassThruMsg {
        protocol_id: c.protocol_id,
        tx_flags: c.tx_flags,
        rx_status: c.rx_status,
        data: c.data[..n].to_vec(),
    })
}

// ----------------------------------------------------------------------------
// Partie vivante : chargement DLL et appels FFI (Windows uniquement)
// ----------------------------------------------------------------------------

#[cfg(windows)]
pub use win::{enumerate_installed, DllPassThru};

#[cfg(windows)]
mod win {
    use super::{
        from_c, interpret_read, map_status, select_device, to_c, J2534Device, J2534Status,
        PassThruMsgC, ReadOutcome, PASS_FILTER,
    };
    use crate::{Error, PassThru, PassThruMsg, Result};
    use libloading::{Library, Symbol};
    use std::ffi::CStr;
    use std::os::raw::{c_char, c_void};
    use std::time::Duration;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    /// Clé standard d'enregistrement des appareils J2534-1 04.04.
    ///
    /// Source : SAE J2534-1 04.04, annexe « Win32 Registry » :
    /// `HKEY_LOCAL_MACHINE\SOFTWARE\PassThruSupport.04.04`, un sous-clé par
    /// appareil avec les valeurs `Name` et `FunctionLibrary`.
    const PASSTHRU_KEY: &str = r"SOFTWARE\PassThruSupport.04.04";

    /// Même clé sous la redirection WOW6432Node. La plupart des DLL J2534 sont
    /// 32 bits et leur installateur 32 bits écrit sous `WOW6432Node` ; un
    /// process 64 bits lisant `SOFTWARE\...` ne les verrait pas sans cela.
    /// TODO(verify-on-car) : emplacement réel des clés du Chipsoft (non prouvé).
    const PASSTHRU_KEY_WOW: &str = r"SOFTWARE\WOW6432Node\PassThruSupport.04.04";

    /// Taille du tampon de `PassThruGetLastError`, en octets.
    ///
    /// Source : SAE J2534-1 04.04 (`char *pErrorDescription` d'au moins 80
    /// octets).
    const LAST_ERROR_LEN: usize = 80;

    /// Nombre de messages alloués par lot de lecture.
    ///
    /// Un `PassThruReadMsgs` remonte souvent plusieurs trames d'un coup (FF +
    /// CF d'un message ISO-TP multi-trames). 16 borne l'allocation (16 ×
    /// ~4152 o ≈ 66 Ko sur le tas) tout en limitant le nombre d'appels ; le
    /// surplus éventuel est retenu par [`crate::J2534Link`] et rendu trame par
    /// trame. Valeur de confort, non imposée par la norme.
    const READ_BATCH: u32 = 16;

    // Signatures FFI, ABI `extern "system"` (= stdcall en 32 bits).
    // Source : SAE J2534-1 04.04, prototypes des fonctions PassThru.
    type OpenFn = unsafe extern "system" fn(*const c_void, *mut u32) -> i32;
    type CloseFn = unsafe extern "system" fn(u32) -> i32;
    type ConnectFn = unsafe extern "system" fn(u32, u32, u32, u32, *mut u32) -> i32;
    type DisconnectFn = unsafe extern "system" fn(u32) -> i32;
    type ReadMsgsFn = unsafe extern "system" fn(u32, *mut PassThruMsgC, *mut u32, u32) -> i32;
    type WriteMsgsFn = unsafe extern "system" fn(u32, *const PassThruMsgC, *mut u32, u32) -> i32;
    type StartMsgFilterFn = unsafe extern "system" fn(
        u32,
        u32,
        *const PassThruMsgC,
        *const PassThruMsgC,
        *const PassThruMsgC,
        *mut u32,
    ) -> i32;
    type GetLastErrorFn = unsafe extern "system" fn(*mut c_char) -> i32;

    /// Lit les appareils J2534 déclarés dans le registre.
    ///
    /// Parcourt les sous-clés de [`PASSTHRU_KEY`] (et de [`PASSTHRU_KEY_WOW`]),
    /// en lisant `Name` et `FunctionLibrary`. Une clé absente (registre vide,
    /// cas de ce PC en phase 0) donne simplement **zéro appareil** — jamais de
    /// panique. Une sous-clé sans l'une des deux valeurs est ignorée.
    pub fn enumerate_installed() -> Result<Vec<J2534Device>> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let mut out = Vec::new();
        for root in [PASSTHRU_KEY, PASSTHRU_KEY_WOW] {
            let Ok(base) = hklm.open_subkey(root) else {
                continue; // Clé absente : rien à ajouter depuis cet emplacement.
            };
            for sub in base.enum_keys().flatten() {
                let Ok(dev) = base.open_subkey(&sub) else {
                    continue;
                };
                let (Ok(name), Ok(lib)) = (
                    dev.get_value::<String, _>("Name"),
                    dev.get_value::<String, _>("FunctionLibrary"),
                ) else {
                    continue; // Sous-clé incomplète : on l'ignore.
                };
                // Dédoublonne (une même DLL peut figurer dans les deux racines).
                if !out.iter().any(|d: &J2534Device| d.function_library == lib) {
                    out.push(J2534Device {
                        name,
                        function_library: lib,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Backend [`PassThru`] réel chargeant une DLL J2534 du fabricant.
    ///
    /// La [`Library`] (`_lib`) est **gardée vivante** le temps que les
    /// pointeurs de fonction restent valides (voir le doc de module : ordre de
    /// `Drop`). Les champs sont déclarés dans l'ordre d'usage, la `Library` en
    /// dernier, de sorte qu'elle soit déchargée après les fonctions.
    pub struct DllPassThru {
        open_fn: OpenFn,
        close_fn: CloseFn,
        connect_fn: ConnectFn,
        disconnect_fn: DisconnectFn,
        read_msgs_fn: ReadMsgsFn,
        write_msgs_fn: WriteMsgsFn,
        start_filter_fn: StartMsgFilterFn,
        get_last_error_fn: GetLastErrorFn,
        /// `DeviceID` rendu par `PassThruOpen`, `None` tant que fermé.
        device_id: Option<u32>,
        /// Doit rester le dernier champ : déchargée après tout appel J2534.
        _lib: Library,
    }

    impl DllPassThru {
        /// Énumère le registre, choisit un appareil (voir [`select_device`]),
        /// charge sa DLL et résout les symboles J2534.
        ///
        /// `preferred` : nom exact d'appareil à préférer, sinon le premier.
        pub fn from_registry(preferred: Option<&str>) -> Result<Self> {
            let devices = enumerate_installed()?;
            let dev = select_device(&devices, preferred)?.clone();
            Self::load(&dev.function_library)
        }

        /// Charge une DLL J2534 par chemin et résout ses symboles.
        pub fn load(function_library: &str) -> Result<Self> {
            // SAFETY : `Library::new` exécute `LoadLibrary` sur un chemin de
            // DLL fourni par le registre J2534. La DLL peut lancer du code à
            // son chargement : risque inhérent à tout pilote J2534, hors de
            // notre contrôle. Aucun pointeur Rust n'est en jeu ici.
            let lib = unsafe { Library::new(function_library) }.map_err(|e| {
                Error::Backend(format!(
                    "cannot load J2534 library {function_library:?}: {e} \
                     (a 32-bit DLL needs an i686 build, see module docs)"
                ))
            })?;

            // SAFETY : chaque symbole est résolu par son nom C exact (NUL
            // terminal). Le type associé reproduit la signature SAE J2534-1
            // 04.04. On copie le pointeur de fonction hors du `Symbol` (les
            // pointeurs de fonction sont `Copy`) : il reste valide tant que
            // `lib` vit, ce que garantit `_lib` ci-dessous. `resolve` borne la
            // durée de vie du `Symbol` à cet appel et n'emprunte pas `lib`
            // au-delà.
            unsafe fn resolve<T: Copy>(lib: &Library, name: &[u8]) -> Result<T> {
                let sym: Symbol<T> = lib.get(name).map_err(|e| {
                    Error::Backend(format!(
                        "J2534 symbol {:?} missing: {e}",
                        String::from_utf8_lossy(&name[..name.len().saturating_sub(1)])
                    ))
                })?;
                Ok(*sym)
            }

            // SAFETY : voir `resolve`. Les noms sont les symboles exportés
            // standard de SAE J2534-1 04.04.
            let (
                open_fn,
                close_fn,
                connect_fn,
                disconnect_fn,
                read_msgs_fn,
                write_msgs_fn,
                start_filter_fn,
                get_last_error_fn,
            ) = unsafe {
                (
                    resolve::<OpenFn>(&lib, b"PassThruOpen\0")?,
                    resolve::<CloseFn>(&lib, b"PassThruClose\0")?,
                    resolve::<ConnectFn>(&lib, b"PassThruConnect\0")?,
                    resolve::<DisconnectFn>(&lib, b"PassThruDisconnect\0")?,
                    resolve::<ReadMsgsFn>(&lib, b"PassThruReadMsgs\0")?,
                    resolve::<WriteMsgsFn>(&lib, b"PassThruWriteMsgs\0")?,
                    resolve::<StartMsgFilterFn>(&lib, b"PassThruStartMsgFilter\0")?,
                    resolve::<GetLastErrorFn>(&lib, b"PassThruGetLastError\0")?,
                )
            };

            Ok(Self {
                open_fn,
                close_fn,
                connect_fn,
                disconnect_fn,
                read_msgs_fn,
                write_msgs_fn,
                start_filter_fn,
                get_last_error_fn,
                device_id: None,
                _lib: lib,
            })
        }

        /// Texte de la dernière erreur J2534, pour enrichir [`Error::Backend`].
        fn last_error(&self) -> String {
            let mut buf = [0u8; LAST_ERROR_LEN];
            // SAFETY : `buf` est un tampon de LAST_ERROR_LEN octets, conforme
            // au minimum de 80 octets de `PassThruGetLastError` ; on passe un
            // `*mut c_char` sur son début et la DLL n'écrit pas au-delà. On ne
            // relit pas via le pointeur : la lecture se fait ensuite sur le
            // slice Rust borné ci-dessous.
            unsafe {
                let _ = (self.get_last_error_fn)(buf.as_mut_ptr() as *mut c_char);
            }
            // NUL terminal garanti côté Rust : si une DLL non conforme remplit
            // les LAST_ERROR_LEN octets sans terminateur, un scan jusqu'au NUL
            // lirait hors tableau. `from_bytes_until_nul` borne la recherche au
            // tampon ; sans NUL, on prend tout le tampon.
            match CStr::from_bytes_until_nul(&buf) {
                Ok(c) => c.to_string_lossy().into_owned(),
                Err(_) => String::from_utf8_lossy(&buf).into_owned(),
            }
        }

        /// Déroule un code retour : `Ok`/`Empty` (voir [`map_status`]), sinon
        /// [`Error::Backend`] enrichie du texte `PassThruGetLastError`.
        fn status(&self, code: i32) -> Result<J2534Status> {
            match map_status(code, "") {
                Err(_) => map_status(code, &self.last_error()),
                ok => ok,
            }
        }
    }

    impl PassThru for DllPassThru {
        fn open(&mut self) -> Result<()> {
            let mut device_id: u32 = 0;
            // SAFETY : premier argument NULL (ouverture du premier appareil de
            // la DLL, conforme SAE J2534-1 04.04) ; `device_id` est un u32
            // valide que la DLL renseigne en sortie.
            let code = unsafe { (self.open_fn)(std::ptr::null(), &mut device_id) };
            self.status(code)?;
            self.device_id = Some(device_id);
            Ok(())
        }

        fn connect(&mut self, protocol_id: u32, flags: u32, baud: u32) -> Result<u32> {
            let device_id = self
                .device_id
                .ok_or_else(|| Error::Backend("connect before open".into()))?;
            let mut channel_id: u32 = 0;
            // SAFETY : `device_id` provient d'un `PassThruOpen` réussi ;
            // `channel_id` est un u32 valide renseigné en sortie. Les entiers
            // sont passés par valeur.
            let code =
                unsafe { (self.connect_fn)(device_id, protocol_id, flags, baud, &mut channel_id) };
            self.status(code)?;
            Ok(channel_id)
        }

        fn start_pass_filter(
            &mut self,
            channel: u32,
            mask: &PassThruMsg,
            pattern: &PassThruMsg,
        ) -> Result<u32> {
            let mask_c = to_c(mask)?;
            let pattern_c = to_c(pattern)?;
            let mut filter_id: u32 = 0;
            // SAFETY : `mask_c`/`pattern_c` vivent jusqu'à la fin de l'appel ;
            // le message de contrôle de flux est NULL (interdit, donc inutile,
            // pour un PASS_FILTER selon SAE J2534-1 04.04) ; `filter_id` est un
            // u32 valide renseigné en sortie.
            let code = unsafe {
                (self.start_filter_fn)(
                    channel,
                    PASS_FILTER,
                    &mask_c,
                    &pattern_c,
                    std::ptr::null(),
                    &mut filter_id,
                )
            };
            self.status(code)?;
            Ok(filter_id)
        }

        fn write_msgs(
            &mut self,
            channel: u32,
            msgs: &[PassThruMsg],
            timeout: Duration,
        ) -> Result<usize> {
            if msgs.is_empty() {
                return Ok(0);
            }
            let batch: Vec<PassThruMsgC> = msgs.iter().map(to_c).collect::<Result<Vec<_>>>()?;
            let mut num: u32 = batch.len() as u32;
            let timeout_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            // SAFETY : `batch` contient `num` structures valides et contiguës ;
            // `num` est passé en entrée (nombre à émettre) puis renseigné en
            // sortie (nombre réellement émis). `batch` vit jusqu'à la fin de
            // l'appel.
            let code =
                unsafe { (self.write_msgs_fn)(channel, batch.as_ptr(), &mut num, timeout_ms) };
            self.status(code)?;
            Ok(num as usize)
        }

        fn read_msgs(&mut self, channel: u32, timeout: Duration) -> Result<Vec<PassThruMsg>> {
            let mut batch: Vec<PassThruMsgC> =
                (0..READ_BATCH).map(|_| PassThruMsgC::zeroed()).collect();
            let mut num: u32 = READ_BATCH;
            let timeout_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            // SAFETY : `batch` offre `READ_BATCH` structures inscriptibles et
            // contiguës ; `num` vaut la capacité en entrée et le nombre lu en
            // sortie. `batch` vit jusqu'à la fin de l'appel.
            let code =
                unsafe { (self.read_msgs_fn)(channel, batch.as_mut_ptr(), &mut num, timeout_ms) };
            // `ERR_TIMEOUT` peut accompagner une lecture **partielle** (des
            // trames déjà écrites, `num` renseigné) ; `interpret_read` ne jette
            // donc pas ces trames, contrairement à `map_status`. Voir
            // `interpret_read` (SAE J2534-1 04.04).
            match interpret_read(code, num, batch.len()) {
                ReadOutcome::Convert(n) => batch[..n].iter().map(from_c).collect(),
                // Tampon vide : lot vide. C'est `J2534Link::recv` qui traduira
                // le vide en `Error::Timeout`.
                ReadOutcome::Empty => Ok(Vec::new()),
                ReadOutcome::Backend => Err(Error::Backend(format!(
                    "J2534 error {code:#04x} ({code}): {}",
                    self.last_error()
                ))),
            }
        }

        fn disconnect(&mut self, channel: u32) -> Result<()> {
            // SAFETY : `channel` provient d'un `PassThruConnect` réussi ; appel
            // par valeur.
            let code = unsafe { (self.disconnect_fn)(channel) };
            self.status(code)?;
            Ok(())
        }

        fn close(&mut self) -> Result<()> {
            // Tolère un double-close : sans appareil ouvert, rien à faire.
            let Some(device_id) = self.device_id.take() else {
                return Ok(());
            };
            // SAFETY : `device_id` provient d'un `PassThruOpen` réussi et n'est
            // utilisé qu'une fois (`take` l'a retiré) ; appel par valeur.
            let code = unsafe { (self.close_fn)(device_id) };
            self.status(code)?;
            Ok(())
        }
    }

    impl Drop for DllPassThru {
        /// Ferme l'appareil s'il est encore ouvert, pour qu'un `DllPassThru`
        /// utilisé **hors** [`crate::J2534Link`] ne laisse pas un appareil
        /// « device busy ». Idempotent via `close` (`device_id.take()`).
        ///
        /// Enveloppé dans `J2534Link`, l'ordre reste correct : `J2534Link::drop`
        /// appelle `close` via le trait (→ `device_id` devient `None`), puis ce
        /// `Drop` voit `None` et ne fait rien — pas de double-close réel, et
        /// `_lib` est encore vivant pendant le `close`.
        fn drop(&mut self) {
            let _ = self.close();
        }
    }
}

// ----------------------------------------------------------------------------
// Tests (partie pure, hôte x86_64, aucun matériel)
// ----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_c_from_c_round_trip() {
        let msg = PassThruMsg {
            protocol_id: 5,
            tx_flags: 0,
            rx_status: 0,
            data: vec![0x00, 0x00, 0x07, 0xE0, 0x02, 0x3E, 0x00],
        };
        let c = to_c(&msg).unwrap();
        assert_eq!(c.protocol_id, 5);
        assert_eq!(c.data_size, 7);
        assert_eq!(&c.data[..7], &msg.data[..]);
        let back = from_c(&c).unwrap();
        assert_eq!(back, msg);
    }

    #[test]
    fn to_c_rejects_oversized_data() {
        let msg = PassThruMsg {
            protocol_id: 5,
            tx_flags: 0,
            rx_status: 0,
            data: vec![0u8; MAX_DATA_LEN + 1],
        };
        assert!(matches!(to_c(&msg), Err(Error::Malformed(_))));
    }

    #[test]
    fn from_c_rejects_inconsistent_data_size() {
        let mut c = PassThruMsgC::zeroed();
        // data_size au-delà de la capacité du tampon : rejet, pas de lecture
        // hors bornes ni de panique.
        c.data_size = (MAX_DATA_LEN + 1) as u32;
        assert!(matches!(from_c(&c), Err(Error::Malformed(_))));
    }

    #[test]
    fn from_c_reads_exactly_data_size_bytes() {
        let mut c = PassThruMsgC::zeroed();
        c.protocol_id = 0x8008;
        c.data_size = 3;
        c.data[0] = 0xAA;
        c.data[1] = 0xBB;
        c.data[2] = 0xCC;
        c.data[3] = 0xFF; // Au-delà de data_size : ne doit pas apparaître.
        let msg = from_c(&c).unwrap();
        assert_eq!(msg.protocol_id, 0x8008);
        assert_eq!(msg.data, vec![0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn map_status_ok() {
        assert_eq!(map_status(STATUS_NOERROR, "").unwrap(), J2534Status::Ok);
    }

    #[test]
    fn map_status_empty_cases() {
        assert_eq!(map_status(ERR_TIMEOUT, "").unwrap(), J2534Status::Empty);
        assert_eq!(
            map_status(ERR_BUFFER_EMPTY, "").unwrap(),
            J2534Status::Empty
        );
    }

    #[test]
    fn map_status_other_is_backend_error_with_code_and_text() {
        let err = map_status(0x07, "ERR_FAILED details").unwrap_err();
        match err {
            Error::Backend(s) => {
                assert!(s.contains("0x07") || s.contains('7'));
                assert!(s.contains("ERR_FAILED details"));
            }
            other => panic!("expected Backend, got {other:?}"),
        }
    }

    #[test]
    fn interpret_read_noerror_converts_num() {
        assert_eq!(
            interpret_read(STATUS_NOERROR, 3, 16),
            ReadOutcome::Convert(3)
        );
    }

    #[test]
    fn interpret_read_timeout_keeps_partial_batch() {
        // Cas clé : ERR_TIMEOUT avec lecture partielle — les 2 trames lues ne
        // doivent pas être jetées.
        assert_eq!(interpret_read(ERR_TIMEOUT, 2, 16), ReadOutcome::Convert(2));
    }

    #[test]
    fn interpret_read_timeout_with_nothing_read_is_convert_zero() {
        assert_eq!(interpret_read(ERR_TIMEOUT, 0, 16), ReadOutcome::Convert(0));
    }

    #[test]
    fn interpret_read_buffer_empty_is_empty_never_converts() {
        // Chemin « zéro » sûr : même si num != 0, on ne convertit pas.
        assert_eq!(interpret_read(ERR_BUFFER_EMPTY, 7, 16), ReadOutcome::Empty);
    }

    #[test]
    fn interpret_read_other_code_is_backend() {
        // 0xD4 : ERR_NOT_SUPPORTED / tension SW-CAN absente côté Chipsoft.
        assert_eq!(interpret_read(0xD4, 0, 16), ReadOutcome::Backend);
    }

    #[test]
    fn interpret_read_clamps_num_to_batch_len() {
        // num > batch_len : borné par .min(batch_len), pas de lecture hors lot.
        assert_eq!(
            interpret_read(STATUS_NOERROR, 99, 16),
            ReadOutcome::Convert(16)
        );
    }

    #[test]
    fn select_device_empty_list_errors() {
        let devs: Vec<J2534Device> = Vec::new();
        assert!(matches!(select_device(&devs, None), Err(Error::Backend(_))));
    }

    #[test]
    fn select_device_falls_back_to_first() {
        let devs = vec![
            J2534Device {
                name: "Alpha".into(),
                function_library: "alpha.dll".into(),
            },
            J2534Device {
                name: "Beta".into(),
                function_library: "beta.dll".into(),
            },
        ];
        assert_eq!(select_device(&devs, None).unwrap().name, "Alpha");
    }

    #[test]
    fn select_device_picks_by_name() {
        let devs = vec![
            J2534Device {
                name: "Alpha".into(),
                function_library: "alpha.dll".into(),
            },
            J2534Device {
                name: "Beta".into(),
                function_library: "beta.dll".into(),
            },
        ];
        assert_eq!(
            select_device(&devs, Some("Beta")).unwrap().function_library,
            "beta.dll"
        );
        // Insensible à la casse (ergonomie, comme find_module du CLI).
        assert_eq!(
            select_device(&devs, Some("beta")).unwrap().function_library,
            "beta.dll"
        );
    }

    #[test]
    fn select_device_unknown_name_errors() {
        let devs = vec![J2534Device {
            name: "Alpha".into(),
            function_library: "alpha.dll".into(),
        }];
        assert!(matches!(
            select_device(&devs, Some("Nope")),
            Err(Error::Backend(_))
        ));
    }

    // Registre vide sur ce PC (phase 0) : enumerate_installed ne panique pas et
    // rend zéro appareil. Test Windows uniquement (la fonction y est définie).
    #[cfg(windows)]
    #[test]
    fn enumerate_installed_does_not_panic_on_empty_registry() {
        let devices = enumerate_installed().expect("enumerate must not error on empty registry");
        // Sur ce PC le registre PassThru est vide (docs/PHASE-0-RECHERCHE.md
        // §5) : on attend 0 appareil, mais un PC avec un pilote installé en
        // aurait davantage — on vérifie surtout l'absence de panique.
        let _ = devices.len();
    }
}
