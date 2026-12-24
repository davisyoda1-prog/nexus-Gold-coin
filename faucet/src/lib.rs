//! Durable distribution policy and ledger for the Nexus Gold testnet faucet.

use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    net::IpAddr,
    path::Path,
};

use nexus_chain::{Address, Amount, Hash};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct FaucetPolicy {
    pub claim_amount: Amount,
    pub address_cooldown_seconds: u64,
    pub client_cooldown_seconds: u64,
    pub address_daily_limit: Amount,
    pub client_daily_claim_limit: u32,
    pub daily_total_limit: Amount,
}

impl FaucetPolicy {
    pub fn validate(self) -> Result<Self, PolicyError> {
        if self.claim_amount == 0 {
            return Err(PolicyError::Configuration("claim amount must be positive"));
        }
        if self.address_cooldown_seconds == 0 || self.client_cooldown_seconds == 0 {
            return Err(PolicyError::Configuration(
                "claim cooldowns must be positive",
            ));
        }
        if self.address_daily_limit < self.claim_amount {
            return Err(PolicyError::Configuration(
                "address daily limit must cover one claim",
            ));
        }
        if self.client_daily_claim_limit == 0 {
            return Err(PolicyError::Configuration(
                "client daily claim limit must be positive",
            ));
        }
        if self.daily_total_limit < self.address_daily_limit {
            return Err(PolicyError::Configuration(
                "total daily limit must cover the address daily limit",
            ));
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ClaimRecord {
    pub timestamp: u64,
    pub client_ip: IpAddr,
    pub recipient: Address,
    pub amount: Amount,
    pub transaction_id: Hash,
}

pub struct FaucetLedger {
    policy: FaucetPolicy,
    records: Vec<ClaimRecord>,
    file: File,
}

impl FaucetLedger {
    pub fn open(path: impl AsRef<Path>, policy: FaucetPolicy) -> Result<Self, LedgerError> {
        let path = path.as_ref();
        let policy = policy.validate()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut records = Vec::new();
        if path.exists() {
            let metadata = fs::metadata(path)?;
            if metadata.len() > MAX_LEDGER_BYTES {
                return Err(LedgerError::TooLarge(metadata.len()));
            }
            for (index, line) in BufReader::new(File::open(path)?).lines().enumerate() {
                let line = line?;
                if !line.trim().is_empty() {
                    records.push(serde_json::from_str(&line).map_err(|error| {
                        LedgerError::InvalidRecord {
                            line: index + 1,
                            error,
                        }
                    })?);
                }
            }
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        Ok(Self {
            policy,
            records,
            file,
        })
    }

    pub fn check(
        &self,
        now: u64,
        client_ip: IpAddr,
        recipient: Address,
    ) -> Result<(), PolicyError> {
        let cutoff = now.saturating_sub(SECONDS_PER_DAY);
        let recent = self
            .records
            .iter()
            .filter(|record| record.timestamp >= cutoff);

        let mut address_total = 0_u64;
        let mut total = 0_u64;
        let mut client_claims = 0_u32;
        let mut last_address_claim = None;
        let mut last_client_claim = None;
        for record in recent {
            total = total
                .checked_add(record.amount)
                .ok_or(PolicyError::AmountOverflow)?;
            if record.recipient == recipient {
                address_total = address_total
                    .checked_add(record.amount)
                    .ok_or(PolicyError::AmountOverflow)?;
                last_address_claim =
                    Some(last_address_claim.unwrap_or(0_u64).max(record.timestamp));
            }
            if record.client_ip == client_ip {
                client_claims = client_claims
                    .checked_add(1)
                    .ok_or(PolicyError::AmountOverflow)?;
                last_client_claim = Some(last_client_claim.unwrap_or(0_u64).max(record.timestamp));
            }
        }
        enforce_cooldown(
            now,
            last_address_claim,
            self.policy.address_cooldown_seconds,
        )?;
        enforce_cooldown(now, last_client_claim, self.policy.client_cooldown_seconds)?;
        if address_total
            .checked_add(self.policy.claim_amount)
            .ok_or(PolicyError::AmountOverflow)?
            > self.policy.address_daily_limit
        {
            return Err(PolicyError::AddressDailyLimit);
        }
        if client_claims >= self.policy.client_daily_claim_limit {
            return Err(PolicyError::ClientDailyLimit);
        }
        if total
            .checked_add(self.policy.claim_amount)
            .ok_or(PolicyError::AmountOverflow)?
            > self.policy.daily_total_limit
        {
            return Err(PolicyError::TotalDailyLimit);
        }
        Ok(())
    }

    pub fn append(&mut self, record: ClaimRecord) -> Result<(), LedgerError> {
        let mut bytes = serde_json::to_vec(&record)?;
        bytes.push(b'\n');
        self.file.write_all(&bytes)?;
        self.file.sync_data()?;
        self.records.push(record);
        Ok(())
    }

    pub fn distributed_last_day(&self, now: u64) -> Result<Amount, PolicyError> {
        let cutoff = now.saturating_sub(SECONDS_PER_DAY);
        self.records
            .iter()
            .filter(|record| record.timestamp >= cutoff)
            .try_fold(0_u64, |sum, record| {
                sum.checked_add(record.amount)
                    .ok_or(PolicyError::AmountOverflow)
            })
    }

    pub fn policy(&self) -> FaucetPolicy {
        self.policy
    }
}

fn enforce_cooldown(now: u64, last_claim: Option<u64>, cooldown: u64) -> Result<(), PolicyError> {
    if let Some(last_claim) = last_claim {
        let available_at = last_claim.saturating_add(cooldown);
        if now < available_at {
            return Err(PolicyError::Cooldown {
                retry_after_seconds: available_at - now,
            });
        }
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("invalid faucet policy: {0}")]
    Configuration(&'static str),
    #[error("claim cooldown is active; retry after {retry_after_seconds} seconds")]
    Cooldown { retry_after_seconds: u64 },
    #[error("recipient reached the daily faucet limit")]
    AddressDailyLimit,
    #[error("client reached the daily faucet limit")]
    ClientDailyLimit,
    #[error("faucet reached its total daily distribution limit")]
    TotalDailyLimit,
    #[error("faucet amount overflow")]
    AmountOverflow,
}

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("faucet ledger is too large: {0} bytes")]
    TooLarge(u64),
    #[error("invalid faucet ledger record at line {line}: {error}")]
    InvalidRecord {
        line: usize,
        error: serde_json::Error,
    },
    #[error("faucet ledger I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("faucet ledger JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    fn address(byte: u8) -> Address {
        Address::from(&nexus_chain::HybridSigningKey::from_seeds(
            [byte; 32],
            [byte.wrapping_add(64); 32],
        ))
    }

    fn policy() -> FaucetPolicy {
        FaucetPolicy {
            claim_amount: 100,
            address_cooldown_seconds: 10,
            client_cooldown_seconds: 5,
            address_daily_limit: 200,
            client_daily_claim_limit: 3,
            daily_total_limit: 300,
        }
    }

    #[test]
    fn enforces_cooldowns_and_daily_limits() {
        let directory = tempfile::tempdir().unwrap();
        let mut ledger =
            FaucetLedger::open(directory.path().join("claims.jsonl"), policy()).unwrap();
        let client: IpAddr = "203.0.113.1".parse().unwrap();
        let other_client: IpAddr = "203.0.113.2".parse().unwrap();
        ledger
            .append(ClaimRecord {
                timestamp: 100,
                client_ip: client,
                recipient: address(1),
                amount: 100,
                transaction_id: Hash([1; 32]),
            })
            .unwrap();
        assert!(matches!(
            ledger.check(105, other_client, address(1)),
            Err(PolicyError::Cooldown { .. })
        ));
        ledger.check(110, other_client, address(1)).unwrap();
        ledger
            .append(ClaimRecord {
                timestamp: 110,
                client_ip: other_client,
                recipient: address(1),
                amount: 100,
                transaction_id: Hash([2; 32]),
            })
            .unwrap();
        assert!(matches!(
            ledger.check(121, client, address(1)),
            Err(PolicyError::AddressDailyLimit)
        ));
        ledger
            .append(ClaimRecord {
                timestamp: 120,
                client_ip: client,
                recipient: address(2),
                amount: 100,
                transaction_id: Hash([3; 32]),
            })
            .unwrap();
        assert!(matches!(
            ledger.check(130, other_client, address(3)),
            Err(PolicyError::TotalDailyLimit)
        ));
    }

    #[test]
    fn reloads_durable_owner_only_records() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("claims.jsonl");
        let client: IpAddr = "203.0.113.1".parse().unwrap();
        let mut ledger = FaucetLedger::open(&path, policy()).unwrap();
        ledger
            .append(ClaimRecord {
                timestamp: 100,
                client_ip: client,
                recipient: address(1),
                amount: 100,
                transaction_id: Hash([1; 32]),
            })
            .unwrap();
        drop(ledger);

        let ledger = FaucetLedger::open(&path, policy()).unwrap();
        assert_eq!(ledger.distributed_last_day(101).unwrap(), 100);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
