//! Manual file response only. Keep the inode, not a copy: rename and chmod
//! change ctime, but preserve ownership, atime (O_NOATIME), mtime and data.
//! The audit target supplies the original permissions, never the caller.
//! Only data already protected by fs-verity can be moved in either direction.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

use rustix::fs::{Mode, OFlags, mkdirat};
use syte_common::{
    ActionOutcome, Event, EventKey, Evidence, ManualAction, ManualReceipt, ManualTarget,
    RespondParams,
};

use crate::{failed, refused};

mod local;
use local::{Slot, Stamp, before, child, directory, identity, private, staging};

const VAULT: &str = "quarantine";
type Check<T> = Result<T, ActionOutcome>;

fn request(params: &RespondParams) -> Check<Option<u64>> {
    match (params.action, params.receipt, params.force) {
        (ManualAction::Quarantine, None, true) => Ok(None),
        (ManualAction::Quarantine, None, false) => Err(refused("package_file")),
        (ManualAction::Restore, Some(seq), false) if seq != 0 => Ok(Some(seq)),
        _ => Err(refused("file_request")),
    }
}

fn candidate(evidence: &Evidence) -> Check<ManualTarget> {
    let [file] = evidence.files.items() else {
        return Err(refused("file_evidence"));
    };
    if evidence.files.is_truncated() {
        return Err(refused("file_evidence"));
    }
    staging(&file.path)?;
    Ok(ManualTarget::File {
        path: file.path.clone(),
        id: file.id.ok_or_else(|| refused("file_identity"))?,
        sha256: file.sha256.ok_or_else(|| refused("file_digest"))?,
        // Filled from the verified descriptor before issuing a preview.
        mode: 0,
    })
}

fn original(params: &RespondParams, receipt: Option<&ManualReceipt>) -> Check<ManualTarget> {
    let receipt = receipt.ok_or_else(|| refused("file_receipt"))?;
    if request(params)? != Some(receipt.seq)
        || receipt.alert != params.alert
        || receipt.action != ManualAction::Quarantine
        || !matches!(receipt.target, ManualTarget::File { .. })
    {
        return Err(refused("file_receipt"));
    }
    Ok(receipt.target.clone())
}

pub(super) fn prepare(
    params: &RespondParams,
    alert: Option<&Event>,
    receipt: Option<&ManualReceipt>,
    operator_pid: u32,
    state_dir: &Path,
    deadline: Instant,
) -> Check<ManualTarget> {
    let restore = request(params)?;
    let mut target = if restore.is_some() {
        original(params, receipt)?
    } else {
        let alert = alert
            .filter(|event| event.key() == params.alert && receipt.is_none())
            .and_then(Event::alert)
            .ok_or_else(|| refused("file_evidence"))?;
        candidate(&alert.evidence)?
    };
    let entry = inspect(&target, restore, operator_pid, state_dir, deadline)?;
    if let Some(seq) = restore {
        entry.check_record(params.alert, seq, &target)?;
    } else if let ManualTarget::File { mode, .. } = &mut target {
        *mode = entry.stamp.mode;
    }
    Ok(target)
}

pub(super) fn execute(
    params: &RespondParams,
    target: &ManualTarget,
    operator_pid: u32,
    state_dir: &Path,
    seq: u64,
    deadline: Instant,
) -> ActionOutcome {
    if params.apply.is_none() || seq == 0 {
        return refused("file_confirmation");
    }
    let result = request(params).and_then(|restore| {
        let entry = inspect(target, restore, operator_pid, state_dir, deadline)?;
        let ManualTarget::File { path, mode, .. } = target else {
            return Err(refused("file_target"));
        };
        let (_, name) = staging(path)?;
        if let Some(original_seq) = restore {
            entry.check_record(params.alert, original_seq, target)?;
            entry.restore(name, original_seq, *mode, deadline)
        } else {
            if entry.stamp.mode != *mode {
                return Err(refused("file_mode"));
            }
            entry.quarantine(name, params.alert, seq, target, deadline)
        }
    });
    match result {
        Ok(()) => ActionOutcome::Done,
        Err(outcome) => outcome,
    }
}

struct Entry {
    state: File,
    vault: Option<File>,
    stage: File,
    file: File,
    stamp: Stamp,
}

fn inspect(
    target: &ManualTarget,
    restore: Option<u64>,
    operator_pid: u32,
    state_dir: &Path,
    deadline: Instant,
) -> Check<Entry> {
    let ManualTarget::File {
        path,
        id,
        sha256,
        mode,
    } = target
    else {
        return Err(refused("file_target"));
    };
    let (parent, name) = staging(path)?;
    if id.volume() == 0 || id.object() == 0 {
        return Err(refused("file_identity"));
    }
    before(deadline)?;
    local::authority(operator_pid)?;
    let stage = directory(Path::new(parent), true, deadline)?;
    let state = directory(state_dir, false, deadline)?;
    if Path::new(parent).starts_with(state_dir) || identity(&stage)? == identity(&state)? {
        return Err(refused("file_path"));
    }
    if identity(&state)?.volume() != id.volume() || identity(&stage)?.volume() != id.volume() {
        return Err(refused("file_device"));
    }
    let vault = match child(&state, VAULT, OFlags::RDONLY | OFlags::DIRECTORY) {
        Ok(dir) => {
            private(&dir)?;
            Some(dir)
        }
        Err(rustix::io::Errno::NOENT) if restore.is_none() => None,
        Err(_) => return Err(refused("vault_directory")),
    };
    let public = Slot::new(&stage, name);
    let leaf;
    let source = if let Some(seq) = restore {
        if !local::safe_mode(*mode) {
            return Err(refused("file_mode"));
        }
        public.vacant()?;
        leaf = seq.to_string();
        let dir = vault.as_ref().ok_or_else(|| refused("vault_directory"))?;
        Slot::new(dir, &leaf)
    } else {
        public.exact_spelling(deadline)?;
        public
    };
    let (file, stamp) = source.verified(*id, *sha256, restore.is_some(), deadline)?;
    Ok(Entry {
        state,
        vault,
        stage,
        file,
        stamp,
    })
}

impl Entry {
    fn vault(&self) -> Check<&File> {
        self.vault
            .as_ref()
            .ok_or_else(|| refused("vault_directory"))
    }

    // Regenerate the exact bounded record rather than treating stored text
    // as instructions. Restore also requires the original staging directory.
    fn record(&self, alert: EventKey, seq: u64, target: &ManualTarget) -> Check<Vec<u8>> {
        serde_json::to_vec(&(
            alert,
            seq,
            target,
            identity(&self.stage)?,
            self.stamp.owner,
            self.stamp.size,
            self.stamp.atime,
            self.stamp.mtime,
        ))
        .map_err(|_| refused("vault_metadata"))
    }

    fn check_record(&self, alert: EventKey, seq: u64, target: &ManualTarget) -> Check<()> {
        let expected = self.record(alert, seq, target)?;
        let mut file = Slot::new(self.vault()?, &format!("{seq}.meta")).metadata_file()?;
        let mut bytes = vec![0; expected.len()];
        if file.read_exact(&mut bytes).is_err()
            || bytes != expected
            || file.read(&mut [0]).ok() != Some(0)
        {
            return Err(refused("vault_metadata"));
        }
        Ok(())
    }

    fn sync(&self) -> Check<()> {
        let results = [
            self.file.sync_all(),
            self.vault()?.sync_all(),
            self.stage.sync_all(),
        ];
        if results.iter().any(Result::is_err) {
            return Err(failed(
                "Vault move may not be durable; inspect both locations",
            ));
        }
        Ok(())
    }

    fn quarantine(
        mut self,
        name: &str,
        alert: EventKey,
        seq: u64,
        target: &ManualTarget,
        deadline: Instant,
    ) -> Check<()> {
        let public = Slot::new(&self.stage, name);
        public.unchanged(&self.file, self.stamp)?;
        before(deadline)?;
        if self.vault.is_none() {
            mkdirat(&self.state, VAULT, Mode::from_raw_mode(0o700))
                .map_err(|_| failed("Cannot create vault"))?;
            let vault = child(&self.state, VAULT, OFlags::RDONLY | OFlags::DIRECTORY)
                .map_err(|_| failed("Cannot open new vault"))?;
            private(&vault)?;
            self.state
                .sync_all()
                .map_err(|_| failed("Cannot sync vault parent"))?;
            self.vault = Some(vault);
        }
        let vault = self.vault()?;
        let leaf = seq.to_string();
        let trapped = Slot::new(vault, &leaf);
        trapped.vacant()?;
        let record = self.record(alert, seq, target)?;
        before(deadline)?;
        let mut meta = Slot::new(vault, &format!("{seq}.meta")).new_metadata_file()?;
        meta.write_all(&record)
            .and_then(|()| meta.sync_all())
            .and_then(|()| vault.sync_all())
            .and_then(|()| self.file.sync_all())
            .map_err(|_| failed("Cannot persist vault metadata"))?;
        self.check_record(alert, seq, target)?;
        public.exact_spelling(deadline)?;
        public.unchanged(&self.file, self.stamp)?;
        before(deadline)?;
        public.move_to(trapped)?;
        // Only roll back from the private vault and never over a new file.
        // Do not chmod a different object caught by the name-based syscall.
        if trapped.check(&self.file, self.stamp).is_err()
            || before(deadline).is_err()
            || local::chmod(&self.file, 0).is_err()
        {
            if trapped.move_to(public).is_err() || self.sync().is_err() {
                return Err(failed("Quarantine rollback failed; inspect vault"));
            }
            return Err(failed("Quarantine rolled back"));
        }
        self.sync()?;
        let mut sealed = self.stamp;
        sealed.mode = 0;
        trapped
            .check(&self.file, sealed)
            .map_err(|_| failed("Check sealed vault entry"))
    }

    fn restore(&self, name: &str, seq: u64, mode: u32, deadline: Instant) -> Check<()> {
        let leaf = seq.to_string();
        let trapped = Slot::new(self.vault()?, &leaf);
        let public = Slot::new(&self.stage, name);
        public.vacant()?;
        trapped.unchanged(&self.file, self.stamp)?;
        before(deadline)?;
        // Set the exact permissions while still behind the 0700 directory.
        // No public path is opened for writing, chmod or removal.
        local::chmod(&self.file, mode)?;
        let mut restored = self.stamp;
        restored.mode = mode;
        if self.file.sync_all().is_err()
            || trapped.check(&self.file, restored).is_err()
            || before(deadline).is_err()
            || trapped.move_to(public).is_err()
        {
            local::chmod(&self.file, 0)?;
            self.sync()?;
            return Err(failed("Restore failed; entry resealed"));
        }
        self.sync()?;
        public
            .published(&self.file, restored)
            .map_err(|_| failed("Check restored file"))
    }
}

#[cfg(test)]
mod tests;
