use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::crypto::{open, random_bytes, seal};
use crate::{ARGON2_M_KIB, ARGON2_P, ARGON2_T};

pub const ROOT_LEN: usize = 32;
const MAGIC: &[u8; 4] = b"YCK1";
const VERSION: u16 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const WRAP_LEN: usize = ROOT_LEN + 16;

#[derive(Clone, Copy)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    pub fn production() -> Self {
        Self {
            m_kib: ARGON2_M_KIB,
            t: ARGON2_T,
            p: ARGON2_P,
        }
    }
}

pub struct Header {
    pub params: KdfParams,
    salt: [u8; SALT_LEN],
    pw_nonce: [u8; NONCE_LEN],
    pw_ct: Vec<u8>,
    rk_nonce: [u8; NONCE_LEN],
    rk_ct: Vec<u8>,
}

fn argon_kek(password: &[u8], salt: &[u8], params: KdfParams) -> Result<Zeroizing<[u8; 32]>, ()> {
    let p = Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|_| ())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, kek.as_mut())
        .map_err(|_| ())?;
    Ok(kek)
}

fn aad(which: u8) -> [u8; 16] {
    const TAG: &[u8] = b"fubaku-kr-v1";
    let mut aad = [0u8; 16];
    aad[..TAG.len()].copy_from_slice(TAG);
    aad[15] = which;
    aad
}

impl Header {
    pub fn create(password: &[u8], params: KdfParams) -> Result<(Self, Zeroizing<[u8; ROOT_LEN]>, Zeroizing<[u8; ROOT_LEN]>), ()> {
        let root = Zeroizing::new(random_bytes::<ROOT_LEN>());
        let recovery = Zeroizing::new(random_bytes::<ROOT_LEN>());
        let salt = random_bytes::<SALT_LEN>();
        let kek = argon_kek(password, &salt, params)?;
        let pw_nonce = random_bytes::<NONCE_LEN>();
        let rk_nonce = random_bytes::<NONCE_LEN>();
        let pw_ct = seal(&kek, &pw_nonce, &aad(1), &root[..])?;
        let rk_ct = seal(&recovery, &rk_nonce, &aad(2), &root[..])?;
        Ok((
            Self {
                params,
                salt,
                pw_nonce,
                pw_ct,
                rk_nonce,
                rk_ct,
            },
            root,
            recovery,
        ))
    }

    pub fn unlock_password(&self, password: &[u8]) -> Result<Zeroizing<[u8; ROOT_LEN]>, ()> {
        let kek = argon_kek(password, &self.salt, self.params)?;
        let pt = open(&kek, &self.pw_nonce, &aad(1), &self.pw_ct)?;
        root_from(pt)
    }

    pub fn unlock_recovery(&self, recovery: &[u8; ROOT_LEN]) -> Result<Zeroizing<[u8; ROOT_LEN]>, ()> {
        let pt = open(recovery, &self.rk_nonce, &aad(2), &self.rk_ct)?;
        root_from(pt)
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("hdr.partial");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&self.encode())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            fsync_dir(dir)?;
        }
        Ok(())
    }

    pub fn load(path: &Path) -> std::io::Result<Self> {
        let mut f = File::open(path)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Self::decode(&buf).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad keyring header"))
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 2 + 12 + SALT_LEN + NONCE_LEN + WRAP_LEN + NONCE_LEN + WRAP_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&self.params.m_kib.to_le_bytes());
        out.extend_from_slice(&self.params.t.to_le_bytes());
        out.extend_from_slice(&self.params.p.to_le_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.pw_nonce);
        out.extend_from_slice(&self.pw_ct);
        out.extend_from_slice(&self.rk_nonce);
        out.extend_from_slice(&self.rk_ct);
        out
    }

    fn decode(buf: &[u8]) -> Result<Self, ()> {
        let need = 4 + 2 + 12 + SALT_LEN + NONCE_LEN + WRAP_LEN + NONCE_LEN + WRAP_LEN;
        if buf.len() != need || &buf[0..4] != MAGIC {
            return Err(());
        }
        let mut i = 4;
        let version = u16::from_le_bytes(buf[i..i + 2].try_into().unwrap());
        i += 2;
        if version != VERSION {
            return Err(());
        }
        let m_kib = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
        i += 4;
        let t = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
        i += 4;
        let p = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
        i += 4;
        let salt = buf[i..i + SALT_LEN].try_into().unwrap();
        i += SALT_LEN;
        let pw_nonce = buf[i..i + NONCE_LEN].try_into().unwrap();
        i += NONCE_LEN;
        let pw_ct = buf[i..i + WRAP_LEN].to_vec();
        i += WRAP_LEN;
        let rk_nonce = buf[i..i + NONCE_LEN].try_into().unwrap();
        i += NONCE_LEN;
        let rk_ct = buf[i..i + WRAP_LEN].to_vec();
        Ok(Self {
            params: KdfParams { m_kib, t, p },
            salt,
            pw_nonce,
            pw_ct,
            rk_nonce,
            rk_ct,
        })
    }
}

fn root_from(pt: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; ROOT_LEN]>, ()> {
    if pt.len() != ROOT_LEN {
        return Err(());
    }
    let mut root = Zeroizing::new([0u8; ROOT_LEN]);
    root.copy_from_slice(&pt);
    Ok(root)
}

fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

pub fn encode_recovery(key: &[u8; ROOT_LEN]) -> String {
    data_encoding::BASE32_NOPAD.encode(key)
}

pub fn decode_recovery(text: &str) -> Result<[u8; ROOT_LEN], ()> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let bytes = data_encoding::BASE32_NOPAD.decode(cleaned.as_bytes()).map_err(|_| ())?;
    if bytes.len() != ROOT_LEN {
        return Err(());
    }
    let mut out = [0u8; ROOT_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}
