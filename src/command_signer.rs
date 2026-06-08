//! External-command signer — signs by shelling out to a CLI (e.g. `waap-cli`), so an MPC/WaaP
//! account with no exportable private key can drive alkahest. Implements alloy's [`Signer`] and
//! [`TxSigner`], so it threads through `AlkahestClient::new_with_signer` and every module unchanged.
//!
//! The command receives the 32-byte digest as a `0x`-hex string (substituted for the `{digest}`
//! token in its args) and must print a 65-byte ECDSA signature (hex) to stdout. A mock command that
//! just echoes a signature is enough to test the plumbing (see tests); `waap-cli sign-digest`
//! (see holonym-foundation/internal-docs#1256) is the production backend.

use alloy::{
    consensus::SignableTransaction,
    network::TxSigner,
    primitives::{Address, ChainId, Signature, B256},
    signers::{Error as SignerError, Result as SignerResult, Signer},
};
use async_trait::async_trait;
use std::process::Stdio;
use tokio::process::Command;

#[derive(Clone, Debug)]
pub struct CommandSigner {
    program: String,
    /// Each arg may contain the literal token `{digest}`, replaced with the 0x-hex digest.
    args: Vec<String>,
    address: Address,
    chain_id: Option<ChainId>,
}

impl CommandSigner {
    pub fn new(program: impl Into<String>, args: Vec<String>, address: Address) -> Self {
        Self {
            program: program.into(),
            args,
            address,
            chain_id: None,
        }
    }

    async fn run_sign(&self, digest: B256) -> SignerResult<Signature> {
        let hexd = format!("0x{}", alloy::hex::encode(digest));
        let args: Vec<String> = self
            .args
            .iter()
            .map(|a| a.replace("{digest}", &hexd))
            .collect();
        let out = Command::new(&self.program)
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(SignerError::other)?;
        if !out.status.success() {
            return Err(SignerError::other(format!(
                "signer command `{}` failed: {}",
                self.program,
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        let s = String::from_utf8_lossy(&out.stdout);
        let s = s.trim().trim_start_matches("0x");
        let bytes = alloy::hex::decode(s).map_err(SignerError::other)?;
        Signature::try_from(bytes.as_slice()).map_err(SignerError::other)
    }
}

#[async_trait]
impl Signer for CommandSigner {
    async fn sign_hash(&self, hash: &B256) -> SignerResult<Signature> {
        self.run_sign(*hash).await
    }
    fn address(&self) -> Address {
        self.address
    }
    fn chain_id(&self) -> Option<ChainId> {
        self.chain_id
    }
    fn set_chain_id(&mut self, chain_id: Option<ChainId>) {
        self.chain_id = chain_id;
    }
}

#[async_trait]
impl TxSigner<Signature> for CommandSigner {
    fn address(&self) -> Address {
        self.address
    }
    async fn sign_transaction(
        &self,
        tx: &mut dyn SignableTransaction<Signature>,
    ) -> SignerResult<Signature> {
        let hash = tx.signature_hash();
        self.run_sign(hash).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::signers::local::PrivateKeySigner;

    // Mock command (`echo <sig>`) → proves spawn → parse → Signature, and that it round-trips
    // through alloy and recovers to the expected address.
    #[tokio::test]
    async fn command_signer_roundtrips_via_mock() {
        let pk = PrivateKeySigner::random();
        let digest = B256::repeat_byte(0x11);
        let expected = pk.sign_hash(&digest).await.unwrap();
        let sig_hex = format!("0x{}", alloy::hex::encode(expected.as_bytes()));

        let signer = CommandSigner::new("echo", vec![sig_hex], pk.address());
        let got = Signer::sign_hash(&signer, &digest).await.unwrap();

        assert_eq!(got, expected);
        assert_eq!(
            got.recover_address_from_prehash(&digest).unwrap(),
            pk.address()
        );
    }
}
