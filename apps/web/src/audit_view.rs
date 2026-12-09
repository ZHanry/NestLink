use crate::{Record, UiCopy, format_time};
use futures_util::future::join3;
use nestlink_protocol::{
    api::{AuditActor, AuditEntry},
    valid_id,
};
use nestlink_sdk::Sdk;
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct AuditActors {
    accounts: HashMap<String, String>,
    devices: HashMap<String, String>,
    nodes: HashMap<String, String>,
}

impl AuditActors {
    pub(super) async fn load(sdk: &Sdk, entries: &[AuditEntry]) -> Self {
        let mut needs_accounts = false;
        let mut needs_devices = false;
        let mut needs_nodes = false;
        for entry in entries {
            match entry.actor {
                AuditActor::Management { .. } => needs_accounts = true,
                AuditActor::Device { .. } | AuditActor::DeviceCredential { .. } => {
                    needs_accounts = true;
                    needs_devices = true;
                }
                AuditActor::Node { .. } => needs_nodes = true,
                _ => {}
            }
        }
        let (accounts, devices, nodes) = join3(
            async {
                if needs_accounts {
                    sdk.accounts().await.unwrap_or_default()
                } else {
                    Vec::new()
                }
            },
            async {
                if needs_devices {
                    sdk.devices().await.unwrap_or_default()
                } else {
                    Vec::new()
                }
            },
            async {
                if needs_nodes {
                    sdk.nodes().await.unwrap_or_default()
                } else {
                    Vec::new()
                }
            },
        )
        .await;
        Self {
            accounts: accounts.into_iter().map(|row| (row.id, row.name)).collect(),
            devices: devices
                .into_iter()
                .map(|row| (row.device.id, row.device.name))
                .collect(),
            nodes: nodes
                .into_iter()
                .map(|row| (row.node.id, row.node.name))
                .collect(),
        }
    }

    pub(super) fn record(&self, entry: AuditEntry) -> Record {
        Record {
            connection_code: None,
            thumbnail_unix_ms: None,
            id: entry.resource_id,
            key: entry.sequence.to_string(),
            title: entry.event,
            detail: self.label(&entry.actor),
            status: format_time(entry.created_at_unix_ms),
            online: None,
            kind: "audit",
            is_relay_node: false,
            is_edge_node: false,
            connectable: false,
            file_session: false,
        }
    }

    fn label(&self, actor: &AuditActor) -> UiCopy {
        match actor {
            AuditActor::Legacy => UiCopy::new("历史记录", "Historical record"),
            AuditActor::LocalOperator => UiCopy::new("本机操作员", "Local operator"),
            AuditActor::Unauthenticated => UiCopy::new("未认证请求", "Unauthenticated request"),
            AuditActor::Management { account_id, .. } => display_name(&self.accounts, account_id)
                .map_or_else(
                    || UiCopy::new("未知管理账号", "Unknown administrator"),
                    named,
                ),
            AuditActor::Device {
                account_id,
                device_id,
                ..
            }
            | AuditActor::DeviceCredential {
                account_id,
                device_id,
            } => display_name(&self.devices, device_id)
                .or_else(|| display_name(&self.accounts, account_id))
                .map_or_else(|| UiCopy::new("未知设备", "Unknown device"), named),
            AuditActor::Node { node_id, .. } => display_name(&self.nodes, node_id)
                .map_or_else(|| UiCopy::new("未知节点", "Unknown node"), named),
        }
    }
}

fn display_name<'a>(directory: &'a HashMap<String, String>, id: &str) -> Option<&'a str> {
    directory
        .get(id)
        .map(|name| name.trim())
        .filter(|name| !name.is_empty() && !valid_id(name))
}

fn named(name: &str) -> UiCopy {
    UiCopy::new(name, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_names_and_missing_directories_are_safe_to_display() {
        let account_id = "fa86f2bd-ed1b-41db-8cd6-3fd871acaa5b".to_owned();
        let device_id = "fa8f3ca5-307f-437c-a7e5-2dad2af42e19".to_owned();
        let actors = AuditActors {
            accounts: HashMap::from([(account_id.clone(), "账号甲".into())]),
            devices: HashMap::from([(device_id.clone(), device_id.clone())]),
            ..AuditActors::default()
        };
        let actor = AuditActor::DeviceCredential {
            account_id,
            device_id,
        };
        assert_eq!(actors.label(&actor).chinese, "账号甲");
        assert_eq!(
            AuditActors::default().label(&actor).english,
            "Unknown device"
        );
    }
}
