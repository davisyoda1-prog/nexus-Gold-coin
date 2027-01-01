//! Durable distribution policy and ledger for the Nexus Gold testnet faucet.

use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use nexus_chain::{Address, Amount, Hash, Transaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;
const COMPACT_LEDGER_BYTES: u64 = 16 * 1024 * 1024;

pub fn canonical_client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(
                u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000,
            )),
        },
    }
}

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
    #[serde(default)]
    pub delivered: bool,
    #[serde(default)]
    pub transaction: Option<Transaction>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum LedgerEntry {
    Delivered {
        delivered_transaction_id: Hash,
    },
    Replaced {
        old_transaction_id: Hash,
        new_transaction_id: Hash,
        new_transaction: Box<Transaction>,
    },
    Claim(Box<ClaimRecord>),
}

pub struct FaucetLedger {
    policy: FaucetPolicy,
    records: Vec<ClaimRecord>,
    file: File,
    path: PathBuf,
    _lock_file: File,
    broken: bool,
}

impl FaucetLedger {
    pub fn open(path: impl AsRef<Path>, policy: FaucetPolicy) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        let policy = policy.validate()?;
        let mut created_dirs = Vec::new();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let mut cursor = parent;
                while !cursor.as_os_str().is_empty() && !cursor.exists() {
                    created_dirs.push(cursor.to_path_buf());
                    let Some(next) = cursor.parent() else {
                        break;
                    };
                    cursor = next;
                }
                if !created_dirs.is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
        }
        let lock_file = acquire_ledger_lock(&path)?;
        let existed = path.exists();
        let mut records: Vec<ClaimRecord> = Vec::new();
        let mut truncate_to = None;
        let mut file_size = 0_u64;
        if path.exists() && existed {
            let metadata = fs::metadata(&path)?;
            file_size = metadata.len();
            if file_size > MAX_LEDGER_BYTES {
                return Err(LedgerError::TooLarge(file_size));
            }
            let mut reader = BufReader::new(File::open(&path)?);
            let mut line = String::new();
            let mut line_number = 0_usize;
            let mut valid_offset = 0_u64;
            loop {
                line.clear();
                let read = reader.read_line(&mut line)?;
                if read == 0 {
                    break;
                }
                line_number += 1;
                let ended_with_newline = line.ends_with('\n');
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    valid_offset += read as u64;
                    continue;
                }
                if !ended_with_newline {
                    truncate_to = Some(valid_offset);
                    break;
                }
                match serde_json::from_str::<LedgerEntry>(trimmed) {
                    Ok(LedgerEntry::Claim(record)) => {
                        records.push(*record);
                        valid_offset += read as u64;
                    }
                    Ok(LedgerEntry::Delivered {
                        delivered_transaction_id,
                    }) => {
                        if let Some(record) = records
                            .iter_mut()
                            .rev()
                            .find(|record| record.transaction_id == delivered_transaction_id)
                        {
                            record.delivered = true;
                            record.transaction = None;
                        }
                        valid_offset += read as u64;
                    }
                    Ok(LedgerEntry::Replaced {
                        old_transaction_id,
                        new_transaction_id,
                        new_transaction,
                    }) => {
                        if let Some(record) = records
                            .iter_mut()
                            .rev()
                            .find(|record| record.transaction_id == old_transaction_id)
                        {
                            record.transaction_id = new_transaction_id;
                            record.transaction = Some(*new_transaction);
                        }
                        valid_offset += read as u64;
                    }
                    Err(error) => {
                        let current_pos = valid_offset + read as u64;
                        if current_pos == file_size {
                            truncate_to = Some(valid_offset);
                            break;
                        }
                        return Err(LedgerError::InvalidRecord {
                            line: line_number,
                            error,
                        });
                    }
                }
            }
        }
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        if let Some(valid_offset) = truncate_to {
            file.set_len(valid_offset)?;
            file.sync_data()?;
            file_size = valid_offset;
        }
        file.seek(SeekFrom::End(0))?;
        if !existed {
            file.sync_all()?;
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            File::open(parent)?.sync_all()?;
            for dir in created_dirs {
                let dir_parent = match dir.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent,
                    _ => Path::new("."),
                };
                File::open(dir_parent)?.sync_all()?;
            }
        }
        let mut ledger = Self {
            policy,
            records,
            file,
            path,
            _lock_file: lock_file,
            broken: false,
        };
        if file_size >= COMPACT_LEDGER_BYTES {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            ledger.compact(now)?;
        }
        Ok(ledger)
    }

    pub fn check(
        &self,
        now: u64,
        client_ip: IpAddr,
        recipient: Address,
    ) -> Result<(), PolicyError> {
        let client_ip = canonical_client_ip(client_ip);
        let cutoff = now.saturating_sub(SECONDS_PER_DAY);
        let mut address_total = 0_u64;
        let mut total = 0_u64;
        let mut client_claims = 0_u32;
        let mut last_address_claim = None;
        let mut last_client_claim = None;
        for record in &self.records {
            if record.recipient == recipient {
                last_address_claim =
                    Some(last_address_claim.unwrap_or(0_u64).max(record.timestamp));
            }
            if canonical_client_ip(record.client_ip) == client_ip {
                last_client_claim = Some(last_client_claim.unwrap_or(0_u64).max(record.timestamp));
            }
            if record.timestamp >= cutoff {
                total = total
                    .checked_add(record.amount)
                    .ok_or(PolicyError::AmountOverflow)?;
                if record.recipient == recipient {
                    address_total = address_total
                        .checked_add(record.amount)
                        .ok_or(PolicyError::AmountOverflow)?;
                }
                if canonical_client_ip(record.client_ip) == client_ip {
                    client_claims = client_claims
                        .checked_add(1)
                        .ok_or(PolicyError::AmountOverflow)?;
                }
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

    pub fn append(&mut self, mut record: ClaimRecord) -> Result<(), LedgerError> {
        if self.broken {
            return Err(LedgerError::Corrupt(
                "faucet ledger requires restart after an incomplete rollback",
            ));
        }
        record.client_ip = canonical_client_ip(record.client_ip);
        let entry = LedgerEntry::Claim(Box::new(record.clone()));
        self.append_entry(&entry)?;
        self.records.push(record);
        if self.file.metadata()?.len() >= COMPACT_LEDGER_BYTES {
            self.compact(
                self.records
                    .last()
                    .map(|record| record.timestamp)
                    .unwrap_or(0),
            )?;
        }
        Ok(())
    }

    pub fn mark_delivered(&mut self, transaction_id: Hash) -> Result<(), LedgerError> {
        if self.broken {
            return Err(LedgerError::Corrupt(
                "faucet ledger requires restart after an incomplete rollback",
            ));
        }
        self.append_entry(&LedgerEntry::Delivered {
            delivered_transaction_id: transaction_id,
        })?;
        if let Some(record) = self
            .records
            .iter_mut()
            .rev()
            .find(|record| record.transaction_id == transaction_id)
        {
            record.delivered = true;
            record.transaction = None;
        }
        Ok(())
    }

    pub fn replace_payout(
        &mut self,
        old_transaction_id: Hash,
        new_transaction_id: Hash,
        new_transaction: Transaction,
    ) -> Result<(), LedgerError> {
        if self.broken {
            return Err(LedgerError::Corrupt(
                "faucet ledger requires restart after an incomplete rollback",
            ));
        }
        self.append_entry(&LedgerEntry::Replaced {
            old_transaction_id,
            new_transaction_id,
            new_transaction: Box::new(new_transaction.clone()),
        })?;
        if let Some(record) = self
            .records
            .iter_mut()
            .rev()
            .find(|record| record.transaction_id == old_transaction_id)
        {
            record.transaction_id = new_transaction_id;
            record.transaction = Some(new_transaction);
        }
        Ok(())
    }

    pub fn pending_payouts(&self) -> Vec<ClaimRecord> {
        self.records
            .iter()
            .filter(|record| !record.delivered && record.transaction.is_some())
            .cloned()
            .collect()
    }

    pub fn compact(&mut self, now: u64) -> Result<(), LedgerError> {
        if self.broken {
            return Err(LedgerError::Corrupt(
                "faucet ledger requires restart after an incomplete rollback",
            ));
        }
        let retention = SECONDS_PER_DAY
            .max(self.policy.address_cooldown_seconds)
            .max(self.policy.client_cooldown_seconds);
        let cutoff = now.saturating_sub(retention);
        let retained: Vec<ClaimRecord> = self
            .records
            .iter()
            .filter(|record| record.timestamp >= cutoff || !record.delivered)
            .cloned()
            .collect();
        let temporary_path = self.path.with_extension("jsonl.tmp");
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut temporary = options.open(&temporary_path)?;
        for record in &retained {
            let mut bytes = serde_json::to_vec(&LedgerEntry::Claim(Box::new(record.clone())))?;
            bytes.push(b'\n');
            temporary.write_all(&bytes)?;
        }
        temporary.sync_all()?;
        fs::rename(&temporary_path, &self.path)?;
        temporary.seek(SeekFrom::End(0))?;
        self.file = temporary;
        self.records = retained;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                File::open(parent)?.sync_all()?;
            }
        }
        Ok(())
    }

    fn append_entry(&mut self, entry: &LedgerEntry) -> Result<(), LedgerError> {
        if self.broken {
            return Err(LedgerError::Corrupt(
                "faucet ledger requires restart after an incomplete rollback",
            ));
        }
        let mut bytes = serde_json::to_vec(entry)?;
        bytes.push(b'\n');
        let original_len = self.file.seek(SeekFrom::End(0))?;
        if let Err(error) = self
            .file
            .write_all(&bytes)
            .and_then(|()| self.file.sync_data())
        {
            if self.file.set_len(original_len).is_err()
                || self.file.sync_data().is_err()
                || self.file.seek(SeekFrom::End(0)).is_err()
            {
                self.broken = true;
            }
            return Err(error.into());
        }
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

fn acquire_ledger_lock(path: &Path) -> Result<File, LedgerError> {
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;
        options
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600);
        let file = options.open(&lock_path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            return Err(LedgerError::Locked(format!(
                "faucet ledger {} is already locked by another process: {error}",
                path.display()
            )));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        options
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|error| {
                LedgerError::Locked(format!(
                    "faucet ledger {} could not be locked: {error}",
                    path.display()
                ))
            })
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
    #[error("{0}")]
    Corrupt(&'static str),
    #[error("invalid faucet ledger record at line {line}: {error}")]
    InvalidRecord {
        line: usize,
        error: serde_json::Error,
    },
    #[error("faucet ledger I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("faucet ledger JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Locked(String),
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
                delivered: true,
                transaction: None,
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
                delivered: true,
                transaction: None,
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
                delivered: true,
                transaction: None,
            })
            .unwrap();
        assert!(matches!(
            ledger.check(130, other_client, address(3)),
            Err(PolicyError::TotalDailyLimit)
        ));

        // Cooldowns longer than 24 hours remain enforced across days.
        let mut long_policy = policy();
        long_policy.address_cooldown_seconds = 2 * SECONDS_PER_DAY;
        let mut long_ledger =
            FaucetLedger::open(directory.path().join("long.jsonl"), long_policy).unwrap();
        long_ledger
            .append(ClaimRecord {
                timestamp: 100,
                client_ip: client,
                recipient: address(4),
                amount: 100,
                transaction_id: Hash([4; 32]),
                delivered: true,
                transaction: None,
            })
            .unwrap();
        assert!(matches!(
            long_ledger.check(100 + SECONDS_PER_DAY + 10, client, address(4)),
            Err(PolicyError::Cooldown { .. })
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
                delivered: false,
                transaction: None,
            })
            .unwrap();
        ledger.mark_delivered(Hash([1; 32])).unwrap();
        drop(ledger);

        // Simulate a partial trailing record from an interrupted write.
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(br#"{"timestamp":200"#).unwrap();
        drop(file);

        let mut ledger = FaucetLedger::open(&path, policy()).unwrap();
        assert!(matches!(
            FaucetLedger::open(&path, policy()),
            Err(LedgerError::Locked(_))
        ));
        assert_eq!(ledger.distributed_last_day(101).unwrap(), 100);
        assert!(ledger.pending_payouts().is_empty());
        ledger.compact(101).unwrap();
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

    #[test]
    fn normalizes_ipv6_subnets_and_ipv4_mapped_addresses_in_faucet_limits() {
        let directory = tempfile::tempdir().unwrap();
        let mut ledger = FaucetLedger::open(directory.path().join("norm.jsonl"), policy()).unwrap();
        let ipv6_a: IpAddr = "2001:db8:abcd:0001::1".parse().unwrap();
        let ipv6_b: IpAddr = "2001:db8:abcd:0001::9999".parse().unwrap();
        ledger
            .append(ClaimRecord {
                timestamp: 100,
                client_ip: ipv6_a,
                recipient: address(1),
                amount: 100,
                transaction_id: Hash([1; 32]),
                delivered: true,
                transaction: None,
            })
            .unwrap();
        assert!(matches!(
            ledger.check(101, ipv6_b, address(2)),
            Err(PolicyError::Cooldown { .. })
        ));

        let ipv4_mapped: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        let ipv4_plain: IpAddr = "203.0.113.5".parse().unwrap();
        ledger
            .append(ClaimRecord {
                timestamp: 200,
                client_ip: ipv4_mapped,
                recipient: address(3),
                amount: 100,
                transaction_id: Hash([2; 32]),
                delivered: true,
                transaction: None,
            })
            .unwrap();
        assert!(matches!(
            ledger.check(201, ipv4_plain, address(4)),
            Err(PolicyError::Cooldown { .. })
        ));
    }
}
