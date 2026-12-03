//! Server-controlled direct-storage eligibility. Unknown tables never vend.
use crate::{Resource, Store};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    DirectAllowed,
    EnforcingEngineOnly,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleState {
    Pending,
    Draining,
    Effective,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogTable {
    #[serde(default)]
    pub policy_revision: u64,
    pub warehouse: String,
    pub root: String,
    pub classification: Classification,
    pub rule_state: RuleState,
    pub drain_until: u64,
    /// Conservative durable high-water mark, including undelivered responses.
    pub latest_direct_expiry: u64,
}
impl CatalogTable {
    pub fn may_vend_direct(&self) -> bool {
        self.classification == Classification::DirectAllowed
            && self.rule_state == RuleState::Effective
            && self.drain_until == 0
    }
}
pub fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
}
pub fn root(root: &str) -> bool {
    let Some(path) = root.strip_prefix("s3://") else {
        return false;
    };
    let parts: Vec<_> = path.split('/').collect();
    parts.len() >= 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && *p != "."
                && *p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}
impl Store {
    pub fn invalidate_catalog(&mut self) {
        for (id, table) in &self.catalog {
            if table.classification == Classification::EnforcingEngineOnly {
                self.catalog_tags
                    .insert(Resource::new("Table", id).key(), true);
            }
        }
        self.catalog.clear();
    }

    pub fn bind_catalog(
        &mut self,
        table: String,
        warehouse: String,
        location: String,
    ) -> Result<()> {
        ensure!(
            uuid(&table) && uuid(&warehouse) && root(&location),
            "invalid catalog binding"
        );
        ensure!(
            self.parents
                .contains_key(&Resource::new("Table", &table).key()),
            "unknown table"
        );
        ensure!(
            self.catalog.iter().all(|(id, b)| id == &table
                || !(b.root == location
                    || b.root.starts_with(&(location.clone() + "/"))
                    || location.starts_with(&(b.root.clone() + "/")))),
            "overlapping table root"
        );
        // Rebinding must not erase expiry history or make a restricted table direct.
        if let Some(old) = self.catalog.get(&table) {
            ensure!(
                old.root == location && old.warehouse == warehouse,
                "location change requires invalidation and draining"
            );
            return Ok(());
        }
        self.catalog.insert(
            table,
            CatalogTable {
                policy_revision: 0,
                warehouse,
                root: location,
                classification: Classification::DirectAllowed,
                rule_state: RuleState::Effective,
                drain_until: 0,
                latest_direct_expiry: 0,
            },
        );
        self.reclassify();
        Ok(())
    }
    pub fn restricted(&self, id: &str) -> bool {
        let table = Resource::new("Table", id);
        let mut applicable = self.ancestors(&table);
        applicable.push(table.clone());
        self.trino.values().any(|b| {
            applicable.contains(&b.resource)
                && (b.region_column.is_some() || b.sensitive_column.is_some())
        }) || applicable
            .iter()
            .any(|r| self.catalog_tags.get(&r.key()) == Some(&true))
    }
    pub fn reclassify(&mut self) {
        let restricted: Vec<_> = self
            .catalog
            .keys()
            .filter(|id| self.restricted(id))
            .cloned()
            .collect();
        for id in restricted {
            let entry = self.catalog.get_mut(&id).expect("enumerated entry");
            if entry.classification == Classification::DirectAllowed {
                entry.classification = Classification::EnforcingEngineOnly;
                entry.rule_state = RuleState::Pending;
                entry.drain_until = entry.latest_direct_expiry.saturating_add(5);
            }
        }
        // Removing a restriction never automatically re-enables direct storage.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Mutation, TrinoBinding};
    const ID: &str = "00000000-0000-0000-0000-000000000002";
    const W: &str = "00000000-0000-0000-0000-000000000001";
    fn table() -> Store {
        let mut s = Store::default();
        s.mutate(Mutation::Put {
            resource: Resource::new("Table", ID),
            parent: None,
            owner: Some("oidc~owner".into()),
        })
        .unwrap();
        s.mutate(Mutation::BindCatalog {
            table: ID.into(),
            warehouse: W.into(),
            root: format!("s3://lake/phase-d/{ID}"),
        })
        .unwrap();
        s
    }
    #[test]
    fn d04_unknown_table_or_unowned_overlapping_root_cannot_be_classified() {
        let mut s = Store::default();
        assert!(
            s.bind_catalog(ID.into(), W.into(), format!("s3://lake/phase-d/{ID}"))
                .is_err()
        );
        for r in [
            "s3://lake",
            "s3://lake/a/../b",
            "s3://lake/a%2fb",
            "s3://lake/a*",
            "s3://lake/a/",
        ] {
            assert!(!root(r));
        }
    }
    #[test]
    fn d06_new_mask_is_pending_and_immediately_prohibits_direct_credentials() {
        let mut s = table();
        assert!(s.catalog[ID].may_vend_direct());
        s.catalog.get_mut(ID).unwrap().rule_state = RuleState::Pending;
        assert!(!s.catalog[ID].may_vend_direct());
        s.catalog.get_mut(ID).unwrap().rule_state = RuleState::Effective;
        s.catalog.get_mut(ID).unwrap().latest_direct_expiry = 1000;
        s.mutate(Mutation::BindTrino {
            name: vec!["iceberg".into(), "ns".into(), "table".into()],
            binding: TrinoBinding {
                resource: Resource::new("Table", ID),
                region_column: None,
                sensitive_column: Some("secret".into()),
            },
        })
        .unwrap();
        let t = &s.catalog[ID];
        assert_eq!(t.classification, Classification::EnforcingEngineOnly);
        assert_eq!(t.rule_state, RuleState::Pending);
        assert_eq!(t.drain_until, 1005);
        // An attempted administrative rebind never resets the drain or protection.
        s.bind_catalog(ID.into(), W.into(), format!("s3://lake/phase-d/{ID}"))
            .unwrap();
        assert_eq!(
            s.catalog[ID].classification,
            Classification::EnforcingEngineOnly
        );
    }
    #[test]
    fn d06_removing_restriction_or_renaming_does_not_restore_direct_access() {
        let mut s = table();
        s.mutate(Mutation::CatalogTag {
            resource: Resource::new("Table", ID),
            restricted: true,
        })
        .unwrap();
        s.mutate(Mutation::CatalogTag {
            resource: Resource::new("Table", ID),
            restricted: false,
        })
        .unwrap();
        assert_eq!(
            s.catalog[ID].classification,
            Classification::EnforcingEngineOnly
        );
        s.mutate(Mutation::UnbindTrino {
            resource: Resource::new("Table", ID),
        })
        .unwrap();
        assert!(!s.catalog.contains_key(ID));
    }
    #[test]
    fn d06_each_new_restriction_has_a_visible_lifecycle_and_replays_are_idempotent() {
        let mut s = table();
        let name = vec!["iceberg".into(), "ns".into(), "table".into()];
        let mut binding = TrinoBinding {
            resource: Resource::new("Table", ID),
            region_column: None,
            sensitive_column: Some("a".into()),
        };
        s.mutate(Mutation::BindTrino {
            name: name.clone(),
            binding: binding.clone(),
        })
        .unwrap();
        s.catalog.get_mut(ID).unwrap().rule_state = RuleState::Effective;
        s.mutate(Mutation::BindTrino {
            name: name.clone(),
            binding: binding.clone(),
        })
        .unwrap();
        assert_eq!(s.catalog[ID].rule_state, RuleState::Effective);
        binding.sensitive_column = Some("b".into());
        s.mutate(Mutation::BindTrino { name, binding }).unwrap();
        assert_eq!(
            s.catalog[ID].classification,
            Classification::EnforcingEngineOnly
        );
        assert_eq!(s.catalog[ID].rule_state, RuleState::Pending);
    }
}
