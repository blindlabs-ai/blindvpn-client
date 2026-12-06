//! Noise-inspired `BVPN0001` handshake with Post-Quantum hybrid PSK mixing
//! and unlinkable Zero-Logs `BlindPassToken` authentication.

use crate::chacha_poly::{chacha20_poly1305_open, chacha20_poly1305_seal, ct_eq_16};
use crate::sha256_hkdf::{ct_eq_32, hkdf_expand_32, hkdf_extract, hmac_sha256, sha256};
use crate::x25519_kdf::{x25519, KeyPair};
use crate::{BVPN_MAGIC, VpnError};

/// Zero-Logs unlinkable `BlindPass` credential separating billing identity
/// from relay exit sessions via salted nullifier + issuer HMAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindPassToken {
    pub epoch: u64,
    pub nullifier: [u8; 32],
    pub mac: [u8; 32],
}

impl BlindPassToken {
    pub fn mint(
        issuer_key: &[u8; 32],
        account_secret: &[u8; 32],
        epoch: u64,
        salt: &[u8; 16],
    ) -> Self {
        let mut pre = [0u8; 56];
        pre[0..32].copy_from_slice(account_secret);
        pre[32..40].copy_from_slice(&epoch.to_le_bytes());
        pre[40..56].copy_from_slice(salt);
        let nullifier = sha256(&pre);
        let mac = Self::compute_mac(issuer_key, epoch, &nullifier);
        Self { epoch, nullifier, mac }
    }

    pub fn verify(&self, issuer_key: &[u8; 32]) -> bool {
        ct_eq_32(&Self::compute_mac(issuer_key, self.epoch, &self.nullifier), &self.mac)
    }

    pub fn to_bytes(&self) -> [u8; 72] {
        let mut out = [0u8; 72];
        out[0..8].copy_from_slice(&self.epoch.to_le_bytes());
        out[8..40].copy_from_slice(&self.nullifier);
        out[40..72].copy_from_slice(&self.mac);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, VpnError> {
        if raw.len() != 72 {
            return Err(VpnError::InvalidLength);
        }
        let mut ep = [0u8; 8];
        let mut nul = [0u8; 32];
        let mut mac = [0u8; 32];
        ep.copy_from_slice(raw.get(0..8).ok_or(VpnError::InvalidLength)?);
        nul.copy_from_slice(raw.get(8..40).ok_or(VpnError::InvalidLength)?);
        mac.copy_from_slice(raw.get(40..72).ok_or(VpnError::InvalidLength)?);
        Ok(Self { epoch: u64::from_le_bytes(ep), nullifier: nul, mac })
    }

    fn compute_mac(issuer_key: &[u8; 32], epoch: u64, nullifier: &[u8; 32]) -> [u8; 32] {
        let mut body = [0u8; 48];
        body[0..8].copy_from_slice(b"BPASS001");
        body[8..16].copy_from_slice(&epoch.to_le_bytes());
        body[16..48].copy_from_slice(nullifier);
        hmac_sha256(issuer_key, &body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKeys {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    pub session_id: u64,
    pub transcript_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeInitMsg {
    pub client_ephemeral_pub: [u8; 32],
    pub encrypted_pass: [u8; 72],
    pub tag: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeRespMsg {
    pub server_ephemeral_pub: [u8; 32],
    pub session_id: u64,
    pub confirm_tag: [u8; 16],
}

pub struct HandshakeInitiator {
    ephemeral: KeyPair,
    server_static_pub: [u8; 32],
    pq_psk: [u8; 32],
    blind_pass: BlindPassToken,
}

impl HandshakeInitiator {
    pub fn new(
        ephemeral_secret: [u8; 32],
        server_static_pub: [u8; 32],
        pq_psk: [u8; 32],
        blind_pass: BlindPassToken,
    ) -> Self {
        Self {
            ephemeral: KeyPair::from_secret(ephemeral_secret),
            server_static_pub,
            pq_psk,
            blind_pass,
        }
    }

    pub fn build_init(&self) -> Result<HandshakeInitMsg, VpnError> {
        let dh_es = x25519(&self.ephemeral.secret, &self.server_static_pub);
        if ct_eq_32(&dh_es, &[0u8; 32]) {
            return Err(VpnError::HandshakeFailed);
        }
        let init_key = derive_init_key(&dh_es, &self.pq_psk);
        let pass_bytes = self.blind_pass.to_bytes();
        let (ct, tag) =
            chacha20_poly1305_seal(&init_key, &[0u8; 12], &self.ephemeral.public, &pass_bytes);
        if ct.len() != 72 {
            return Err(VpnError::InvalidLength);
        }
        let mut encrypted_pass = [0u8; 72];
        encrypted_pass.copy_from_slice(&ct);
        Ok(HandshakeInitMsg { client_ephemeral_pub: self.ephemeral.public, encrypted_pass, tag })
    }

    pub fn complete(&self, resp: &HandshakeRespMsg) -> Result<SessionKeys, VpnError> {
        let dh_es = x25519(&self.ephemeral.secret, &self.server_static_pub);
        let dh_ee = x25519(&self.ephemeral.secret, &resp.server_ephemeral_pub);
        if ct_eq_32(&dh_es, &[0u8; 32]) || ct_eq_32(&dh_ee, &[0u8; 32]) {
            return Err(VpnError::HandshakeFailed);
        }
        let (c2s, s2c, confirm, th) = derive_session_material(
            &dh_es, &dh_ee, &self.pq_psk,
            &self.ephemeral.public, &resp.server_ephemeral_pub, resp.session_id,
        );
        if !ct_eq_16(&confirm, &resp.confirm_tag) {
            return Err(VpnError::HandshakeFailed);
        }
        Ok(SessionKeys { tx_key: c2s, rx_key: s2c, session_id: resp.session_id, transcript_hash: th })
    }
}

pub struct HandshakeResponder {
    server_static: KeyPair,
    server_ephemeral: KeyPair,
    pq_psk: [u8; 32],
    issuer_key: [u8; 32],
}

impl HandshakeResponder {
    pub fn new(
        server_static_secret: [u8; 32],
        server_ephemeral_secret: [u8; 32],
        pq_psk: [u8; 32],
        issuer_key: [u8; 32],
    ) -> Self {
        Self {
            server_static: KeyPair::from_secret(server_static_secret),
            server_ephemeral: KeyPair::from_secret(server_ephemeral_secret),
            pq_psk,
            issuer_key,
        }
    }

    pub fn accept_init(
        &self,
        init: &HandshakeInitMsg,
        session_id: u64,
    ) -> Result<(HandshakeRespMsg, SessionKeys), VpnError> {
        let dh_es = x25519(&self.server_static.secret, &init.client_ephemeral_pub);
        if ct_eq_32(&dh_es, &[0u8; 32]) {
            return Err(VpnError::HandshakeFailed);
        }
        let init_key = derive_init_key(&dh_es, &self.pq_psk);
        let pt = chacha20_poly1305_open(
            &init_key, &[0u8; 12], &init.client_ephemeral_pub, &init.encrypted_pass, &init.tag,
        )?;
        let pass = BlindPassToken::from_bytes(&pt)?;
        if !pass.verify(&self.issuer_key) {
            return Err(VpnError::HandshakeFailed);
        }
        let dh_ee = x25519(&self.server_ephemeral.secret, &init.client_ephemeral_pub);
        if ct_eq_32(&dh_ee, &[0u8; 32]) {
            return Err(VpnError::HandshakeFailed);
        }
        let (c2s, s2c, confirm, th) = derive_session_material(
            &dh_es, &dh_ee, &self.pq_psk,
            &init.client_ephemeral_pub, &self.server_ephemeral.public, session_id,
        );
        let resp = HandshakeRespMsg {
            server_ephemeral_pub: self.server_ephemeral.public,
            session_id,
            confirm_tag: confirm,
        };
        let keys = SessionKeys { tx_key: s2c, rx_key: c2s, session_id, transcript_hash: th };
        Ok((resp, keys))
    }
}

fn derive_init_key(dh_es: &[u8; 32], pq_psk: &[u8; 32]) -> [u8; 32] {
    hkdf_expand_32(&hkdf_extract(pq_psk, dh_es), b"BVPN0001-INIT-KEY")
}

fn derive_session_material(
    dh_es: &[u8; 32],
    dh_ee: &[u8; 32],
    pq_psk: &[u8; 32],
    cli_pub: &[u8; 32],
    srv_pub: &[u8; 32],
    session_id: u64,
) -> ([u8; 32], [u8; 32], [u8; 16], [u8; 32]) {
    let mut ikm = [0u8; 96];
    ikm[0..32].copy_from_slice(dh_es);
    ikm[32..64].copy_from_slice(dh_ee);
    ikm[64..96].copy_from_slice(pq_psk);
    let mut tr = [0u8; 80];
    tr[0..8].copy_from_slice(&BVPN_MAGIC);
    tr[8..40].copy_from_slice(cli_pub);
    tr[40..72].copy_from_slice(srv_pub);
    tr[72..80].copy_from_slice(&session_id.to_le_bytes());
    let th = sha256(&tr);
    let prk = hkdf_extract(&th, &ikm);
    let c2s = hkdf_expand_32(&prk, b"BVPN0001-C2S-AEAD");
    let s2c = hkdf_expand_32(&prk, b"BVPN0001-S2C-AEAD");
    let cfm_full = hkdf_expand_32(&prk, b"BVPN0001-CONFIRM");
    let mut confirm = [0u8; 16];
    confirm.copy_from_slice(&cfm_full[0..16]);
    (c2s, s2c, confirm, th)
}
