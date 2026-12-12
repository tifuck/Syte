//! Kernel and system state payloads.

use serde::{Deserialize, Serialize};

use crate::{FileId, NameText, PathText};

/// Payload of `kernel.module_load` and `kernel.module_unload`: a kernel
/// module.
///
/// Wire form: `{"name":<Text>,"path":<Text>,"id":<FileId>}`; `name`
/// required, `path` and `id` omitted when not known (a module loaded from
/// memory with `init_module` has no file).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KernelModule {
    /// The module name.
    pub name: NameText,
    /// The file the module was loaded from (`finit_module`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathText>,
    /// The identity of that file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<FileId>,
}

/// Payload of `kernel.bpf_load`: the event's process loaded an eBPF program
/// (the agent's own loads are not reported).
///
/// Wire form: `{"prog_type":<Text>,"name":<Text>,"prog_id":<number>}`; each
/// omitted when not known (`{}` is valid).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BpfLoad {
    /// The program type as the kernel names it, for example `kprobe`. Free
    /// text: the kernel adds program types.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prog_type: Option<NameText>,
    /// The program name given at load.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<NameText>,
    /// The kernel's program id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prog_id: Option<u32>,
}

/// Payload of `kernel.kexec_load`: the event's process loaded a new kernel
/// for `kexec` (`kexec_load` or `kexec_file_load`).
///
/// Wire form: `{"path":<Text>,"id":<FileId>}`; each omitted when not known
/// (`kexec_load` passes memory, not a file).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KexecLoad {
    /// The kernel image file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathText>,
    /// The identity of that file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<FileId>,
}

/// Payload of `kernel.mount`: the event's process mounted a file system.
///
/// Wire form: `{"source":<Text>,"target":<Text>,"fs_type":<Text>}`;
/// `target` required, the others omitted when not known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Mount {
    /// What was mounted: a device path, a directory for bind mounts, or a
    /// name such as `overlay`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<PathText>,
    /// The mount point.
    pub target: PathText,
    /// The file system type, for example `ext4`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs_type: Option<NameText>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<T>(value: &T, json: &str)
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        assert_eq!(serde_json::to_string(value).unwrap(), json);
        assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value);
    }

    #[test]
    fn kernel_payloads_have_the_pinned_wire_form() {
        check(
            &KernelModule {
                name: NameText::from("evil"),
                path: Some(PathText::from("/tmp/evil.ko")),
                id: Some(FileId::new(3, 4)),
            },
            r#"{"name":"evil","path":"/tmp/evil.ko","id":"3:4"}"#,
        );
        check(
            &BpfLoad {
                prog_type: Some(NameText::from("kprobe")),
                name: Some(NameText::from("hide")),
                prog_id: Some(42),
            },
            r#"{"prog_type":"kprobe","name":"hide","prog_id":42}"#,
        );
        check(&BpfLoad::default(), "{}");
        check(&KexecLoad::default(), "{}");
        check(
            &KexecLoad {
                path: Some(PathText::from("/boot/vmlinuz")),
                id: None,
            },
            r#"{"path":"/boot/vmlinuz"}"#,
        );
        check(
            &Mount {
                source: Some(PathText::from("/dev/sda1")),
                target: PathText::from("/mnt"),
                fs_type: Some(NameText::from("ext4")),
            },
            r#"{"source":"/dev/sda1","target":"/mnt","fs_type":"ext4"}"#,
        );
    }

    #[test]
    fn rejects_malformed_kernel_payloads() {
        for bad in ["{}", r#"{"name":1}"#, r#"{"name":"m","id":"1"}"#, "[]"] {
            assert!(serde_json::from_str::<KernelModule>(bad).is_err(), "{bad}");
        }
        for bad in [r#"{"prog_id":-1}"#, r#"{"prog_id":"1"}"#, "null"] {
            assert!(serde_json::from_str::<BpfLoad>(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<KexecLoad>(r#"{"path":5}"#).is_err());
        assert!(serde_json::from_str::<Mount>(r#"{"source":"/dev/sda1"}"#).is_err());
    }
}
