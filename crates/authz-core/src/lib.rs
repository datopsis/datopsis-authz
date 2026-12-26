//! Cedar evaluation of a transactionally loaded relationship graph.
pub mod catalog;
use anyhow::{Result, bail};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, Policy, PolicyId,
    PolicySet, Request, Schema, ValidationMode, Validator,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::str::FromStr;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resource {
    pub kind: String,
    pub id: String,
}
impl Resource {
    pub fn new(kind: &str, id: impl ToString) -> Self {
        Self {
            kind: kind.into(),
            id: id.to_string(),
        }
    }
    pub fn uid(&self) -> Value {
        json!({"type": self.kind, "id": self.id})
    }
    pub fn key(&self) -> String {
        format!("{}:{}", self.kind, self.id)
    }
    /// Typed Cedar entity UID. Cedar renders it with its own escaping, so any
    /// identifier text round-trips into generated policies.
    fn entity(&self) -> Result<EntityUid> {
        Ok(EntityUid::from_type_name_and_id(
            EntityTypeName::from_str(&self.kind)?,
            EntityId::new(&self.id),
        ))
    }
}

/// Longest accepted identifier, attribute or SQL name, in bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 1024;
/// Write-time identifier rule: bounded length and no control characters.
/// Emptiness is checked by the callers that require a value.
pub fn validate_text(value: &str, what: &str) -> Result<()> {
    anyhow::ensure!(
        value.len() <= MAX_IDENTIFIER_BYTES && !value.chars().any(char::is_control),
        "invalid {what}: too long or contains control characters"
    );
    Ok(())
}
fn validate_resource(resource: &Resource, what: &str) -> Result<()> {
    validate_text(&resource.kind, what)?;
    validate_text(&resource.id, what)
}
/// Trino folds every SQL identifier to lower case; bindings follow that rule so
/// a differently spelled catalog name can neither miss a mask nor alias a table.
pub fn sql_name(value: &str) -> String {
    value.to_lowercase()
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    #[serde(default)]
    pub deny: bool,
    pub principal: String,
    pub groups: Vec<String>,
    pub action: String,
    pub resource: Resource,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Verdict {
    pub allowed: bool,
    pub policies: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grant {
    pub subject: Resource,
    pub resource: Resource,
    pub access: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Store {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub catalog: BTreeMap<String, catalog::CatalogTable>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub catalog_tags: BTreeMap<String, bool>,
    pub parents: BTreeMap<String, (Resource, Option<Resource>)>,
    pub grants: Vec<Grant>,
    /// Durable SQL-name bindings and bounded obligations; trusted administration only.
    #[serde(default)]
    pub trino: BTreeMap<String, TrinoBinding>,
    #[serde(default)]
    pub regions: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrinoBinding {
    pub resource: Resource,
    pub region_column: Option<String>,
    pub sensitive_column: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Mutation {
    BindCatalog {
        table: String,
        warehouse: String,
        root: String,
    },
    CatalogTag {
        resource: Resource,
        restricted: bool,
    },
    BindTrino {
        name: Vec<String>,
        binding: TrinoBinding,
    },
    /// Remove every SQL name bound to a table, e.g. before a catalog rename
    /// or drop. Missing bindings deny until an administrator rebinds.
    UnbindTrino {
        resource: Resource,
    },
    SetRegion {
        principal: String,
        region: String,
    },
    Put {
        resource: Resource,
        parent: Option<Resource>,
        owner: Option<String>,
    },
    Delete {
        resource: Resource,
    },
    Grant {
        grant: Grant,
        remove: bool,
    },
}
/// Reject malformed identifiers before any state is read or changed.
pub fn validate_mutation(mutation: &Mutation) -> Result<()> {
    match mutation {
        Mutation::BindCatalog {
            table,
            warehouse,
            root,
        } => {
            anyhow::ensure!(
                catalog::uuid(table) && catalog::uuid(warehouse) && catalog::root(root),
                "invalid catalog binding"
            );
        }
        Mutation::CatalogTag { resource, .. } => validate_resource(resource, "tag resource")?,
        Mutation::BindTrino { name, binding } => {
            for part in name {
                validate_text(part, "SQL name")?;
            }
            validate_resource(&binding.resource, "binding resource")?;
            for column in [&binding.region_column, &binding.sensitive_column]
                .into_iter()
                .flatten()
            {
                validate_text(column, "column")?;
            }
        }
        Mutation::UnbindTrino { resource } => validate_resource(resource, "resource")?,
        Mutation::SetRegion { principal, region } => {
            validate_text(principal, "principal")?;
            validate_text(region, "region")?;
        }
        Mutation::Put {
            resource,
            parent,
            owner,
        } => {
            validate_resource(resource, "resource")?;
            anyhow::ensure!(!resource.id.is_empty(), "empty resource ID");
            if let Some(parent) = parent {
                validate_resource(parent, "parent")?;
                anyhow::ensure!(!parent.id.is_empty(), "empty parent ID");
            }
            if let Some(owner) = owner {
                validate_text(owner, "owner")?;
            }
        }
        Mutation::Delete { resource } => {
            validate_resource(resource, "resource")?;
            anyhow::ensure!(!resource.id.is_empty(), "empty resource ID before delete");
        }
        // Removal must always be possible, so an operator can delete a legacy
        // record that predates validation; only additions are checked.
        Mutation::Grant { remove: true, .. } => (),
        Mutation::Grant { grant, .. } => {
            validate_resource(&grant.subject, "grant subject")?;
            validate_resource(&grant.resource, "grant resource")?;
            validate_text(&grant.access, "access")?;
        }
    }
    Ok(())
}
impl Store {
    pub fn mutate(&mut self, mutation: Mutation) -> Result<()> {
        validate_mutation(&mutation)?;
        let new_restriction = match &mutation {
            Mutation::BindTrino { name, binding }
                if binding.region_column.is_some() || binding.sensitive_column.is_some() =>
            {
                let name: Vec<_> = name.iter().map(|s| sql_name(s)).collect();
                (self.trino.get(&serde_json::to_string(&name)?) != Some(binding))
                    .then(|| binding.resource.clone())
            }
            Mutation::CatalogTag {
                resource,
                restricted: true,
            } if self.catalog_tags.get(&resource.key()) != Some(&true) => Some(resource.clone()),
            _ => None,
        };
        match mutation {
            Mutation::BindCatalog {
                table,
                warehouse,
                root,
            } => self.bind_catalog(table, warehouse, root)?,
            Mutation::CatalogTag {
                resource,
                restricted,
            } => {
                anyhow::ensure!(
                    self.parents.contains_key(&resource.key()),
                    "unknown tag resource"
                );
                self.catalog_tags.insert(resource.key(), restricted);
            }
            Mutation::BindTrino { name, binding } => {
                anyhow::ensure!(
                    name.len() == 3
                        && name.iter().all(|s| !s.is_empty())
                        && binding.resource.kind == "Table"
                        && self.parents.contains_key(&binding.resource.key()),
                    "invalid binding"
                );
                anyhow::ensure!(
                    [&binding.region_column, &binding.sensitive_column]
                        .iter()
                        .all(|s| s
                            .as_ref()
                            .is_none_or(|s| !s.is_empty() && !s.contains('\0'))),
                    "invalid column"
                );
                let name: Vec<String> = name.iter().map(|s| sql_name(s)).collect();
                // Column names stay as written: the row filter quotes them and
                // Trino resolves identifiers case-insensitively; masks compare folded.
                self.trino.insert(serde_json::to_string(&name)?, binding);
            }
            Mutation::UnbindTrino { resource } => {
                self.invalidate_catalog();
                self.trino.retain(|_, b| b.resource != resource);
            }
            Mutation::SetRegion { principal, region } => {
                anyhow::ensure!(
                    !principal.is_empty() && !region.contains('\0'),
                    "invalid region"
                );
                self.regions.insert(principal, region);
            }
            Mutation::Put {
                resource,
                parent,
                owner,
            } => {
                // Changing an existing hierarchy edge invalidates eligibility;
                // adding an unrelated new table cannot stale another table's rules.
                if self
                    .parents
                    .get(&resource.key())
                    .is_some_and(|(_, previous)| previous != &parent)
                {
                    self.invalidate_catalog();
                }
                let allowed_parent = match resource.kind.as_str() {
                    "Server" => None,
                    "Project" => Some(&["Server"][..]),
                    "Tag" => Some(&["Project"][..]),
                    "Warehouse" => Some(&["Project"][..]),
                    "Namespace" => Some(&["Warehouse", "Namespace"][..]),
                    "Table" | "View" | "GenericTable" => Some(&["Namespace"][..]),
                    _ => bail!("unsupported hierarchy resource"),
                };
                if let Some(p) = &parent {
                    anyhow::ensure!(
                        allowed_parent.is_some_and(|kinds| kinds.contains(&p.kind.as_str())),
                        "invalid parent type"
                    );
                }
                if let Some(p) = &parent
                    && (p == &resource || self.ancestors(p).contains(&resource))
                {
                    bail!("hierarchy cycle");
                }
                // Detach/rename invalidates SQL names. Rebinding is explicit and fail closed.
                if parent.is_none() {
                    let affected: Vec<_> = self
                        .trino
                        .iter()
                        .filter(|(_, b)| {
                            b.resource == resource
                                || self.ancestors(&b.resource).contains(&resource)
                        })
                        .map(|(name, _)| name.clone())
                        .collect();
                    self.trino.retain(|name, _| !affected.contains(name));
                }
                self.parents
                    .insert(resource.key(), (resource.clone(), parent));
                if let Some(id) = owner {
                    let grant = Grant {
                        subject: Resource::new("User", id),
                        resource,
                        access: "owner".into(),
                    };
                    if !self.grants.contains(&grant) {
                        self.grants.push(grant);
                    }
                }
            }
            Mutation::Delete { resource } => {
                self.invalidate_catalog();
                self.trino.retain(|_, b| b.resource != resource);
                self.parents.remove(&resource.key());
                self.grants
                    .retain(|g| g.resource != resource && g.subject != resource);
            }
            Mutation::Grant {
                grant,
                remove: true,
            } => self.grants.retain(|g| g != &grant),
            Mutation::Grant { grant, remove } => {
                anyhow::ensure!(
                    ["User", "Group"].contains(&grant.subject.kind.as_str()),
                    "unsupported subject"
                );
                anyhow::ensure!(
                    [
                        "Server",
                        "Project",
                        "Warehouse",
                        "Namespace",
                        "Table",
                        "View",
                        "GenericTable"
                    ]
                    .contains(&grant.resource.kind.as_str()),
                    "unsupported resource"
                );
                if !["owner", "select", "unmask", "unrestricted_rows"]
                    .contains(&grant.access.as_str())
                {
                    bail!("unsupported grant");
                }
                if remove {
                    self.grants.retain(|g| g != &grant);
                } else if !self.grants.contains(&grant) {
                    self.grants.push(grant);
                }
            }
        }
        self.reclassify();
        if let Some(resource) = new_restriction {
            let affected: Vec<_> = self
                .catalog
                .keys()
                .filter(|id| {
                    let table = Resource::new("Table", id);
                    table == resource || self.ancestors(&table).contains(&resource)
                })
                .cloned()
                .collect();
            for id in affected {
                if let Some(table) = self.catalog.get_mut(&id) {
                    table.rule_state = catalog::RuleState::Pending;
                    table.drain_until = table
                        .drain_until
                        .max(table.latest_direct_expiry.saturating_add(5));
                }
            }
        }
        Ok(())
    }
    fn ancestors(&self, resource: &Resource) -> Vec<Resource> {
        let mut result = vec![];
        let mut current = resource;
        while let Some((_, Some(parent))) = self.parents.get(&current.key()) {
            if result.contains(parent) {
                break;
            }
            result.push(parent.clone());
            current = parent;
        }
        result
    }
    pub fn decide(&self, check: &Check) -> Result<Verdict> {
        if check.deny || check.principal.is_empty() {
            return Ok(Verdict {
                allowed: false,
                policies: vec![],
            });
        }
        let mut entities: Vec<Value> = self.parents.values().map(|(r, p)| json!({
            "uid": r.uid(), "attrs": {}, "parents": p.iter().map(Resource::uid).collect::<Vec<_>>()
        })).collect();
        entities.push(json!({"uid": {"type":"User", "id":check.principal}, "attrs":{},
            "parents":check.groups.iter().map(|id| json!({"type":"Group", "id":id})).collect::<Vec<_>>() }));
        for group in &check.groups {
            entities.push(json!({"uid":{"type":"Group","id":group},"attrs":{},"parents":[]}));
        }
        let mut policies = PolicySet::new();
        policies.add(Policy::parse(Some(PolicyId::new("self-read")), "permit(principal, action, resource) when { context.operation == \"read_self\" && resource == principal };")?)?;
        for g in &self.grants {
            use sha2::{Digest, Sha256};
            let i = format!("{:x}", Sha256::digest(serde_json::to_vec(g)?));
            // Visibility travels up only for discovery, never for data or mutations.
            let discover = ["include_in_list", "use", "get_config", "list_namespaces"]
                .contains(&check.action.as_str());
            let upward = discover && self.ancestors(&g.resource).contains(&check.resource);
            let actions = if g.access == "owner" {
                "true"
            } else if g.access == "unmask" {
                "context.operation == \"unmask\""
            } else if g.access == "unrestricted_rows" {
                "context.operation == \"unrestricted_rows\""
            } else {
                "[\"read_data\", \"get_metadata\", \"list_tables\", \"list_views\", \"list_namespaces\", \"include_in_list\", \"use\", \"get_config\"].contains(context.operation)"
            };
            // Grants only permit. A stored record that cannot be represented is
            // skipped: that can only remove its own access, never block others.
            let policy = (|| -> Result<Policy> {
                Ok(Policy::parse(
                    Some(PolicyId::new(format!("grant-{i}"))),
                    format!(
                        "@id(\"grant-{i}\") permit(principal in {}, action, resource) when {{ ({actions}) && (resource in {} || {}) }};\n",
                        g.subject.entity()?,
                        g.resource.entity()?,
                        upward
                    ),
                )?)
            })();
            match policy {
                Ok(policy) => policies.add(policy)?,
                Err(error) => eprintln!("skipping unrepresentable grant {i}: {error}"),
            }
        }
        let validation = Validator::new(schema()?).validate(&policies, ValidationMode::Strict);
        anyhow::ensure!(
            validation.validation_passed(),
            "generated policy failed schema validation"
        );
        let request = Request::new(
            Resource::new("User", &check.principal).entity()?,
            "Action::\"check\"".parse()?,
            check.resource.entity()?,
            Context::from_json_value(json!({"operation":check.action}), None)?,
            None,
        )?;
        let response = Authorizer::new().is_authorized(
            &request,
            &policies,
            &Entities::from_json_value(json!(entities), None)?,
        );
        if response.diagnostics().errors().next().is_some() {
            bail!("Cedar evaluation error");
        }
        Ok(Verdict {
            allowed: response.decision() == Decision::Allow,
            policies: response
                .diagnostics()
                .reason()
                .map(ToString::to_string)
                .collect(),
        })
    }
}
fn schema() -> Result<Schema> {
    Ok(Schema::from_json_value(serde_json::from_str(
        include_str!("../../../policies/schema.json"),
    )?)?)
}
pub fn validate_schema() -> Result<()> {
    schema()?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn namespace_detach_removes_descendant_sql_bindings_and_inherited_access() -> Result<()> {
        let mut s = Store::default();
        let parent = Resource::new("Namespace", "parent");
        let child = Resource::new("Namespace", "child");
        let table = Resource::new("Table", "table");
        for (resource, parent, owner) in [
            (parent.clone(), None, Some("alice".into())),
            (child.clone(), Some(parent.clone()), None),
            (table.clone(), Some(child.clone()), None),
        ] {
            s.mutate(Mutation::Put {
                resource,
                parent,
                owner,
            })?;
        }
        s.mutate(Mutation::BindTrino {
            name: vec!["catalog".into(), "child".into(), "table".into()],
            binding: TrinoBinding {
                resource: table.clone(),
                region_column: None,
                sensitive_column: None,
            },
        })?;
        let check = Check {
            deny: false,
            principal: "alice".into(),
            groups: vec![],
            action: "read_data".into(),
            resource: table,
        };
        assert!(s.decide(&check)?.allowed);
        s.mutate(Mutation::Put {
            resource: child,
            parent: None,
            owner: None,
        })?;
        assert!(!s.decide(&check)?.allowed);
        assert!(s.trino.is_empty());
        Ok(())
    }

    #[test]
    fn durable_bindings_detach_and_exception_grants() -> Result<()> {
        // An existing slice-1 graph remains readable without new fields.
        let mut store: Store = serde_json::from_value(json!({"parents":{},"grants":[]}))?;
        let table = Resource::new("Table", "one");
        let binding = TrinoBinding {
            resource: table.clone(),
            region_column: Some("region".into()),
            sensitive_column: Some("secret".into()),
        };
        let bind = Mutation::BindTrino {
            name: vec!["iceberg".into(), "ns".into(), "one".into()],
            binding,
        };
        assert!(store.mutate(bind.clone()).is_err());
        store.mutate(Mutation::Put {
            resource: table.clone(),
            parent: None,
            owner: None,
        })?;
        store.mutate(bind.clone())?;
        store.mutate(Mutation::SetRegion {
            principal: "alice".into(),
            region: "eu".into(),
        })?;
        store.mutate(Mutation::Grant {
            grant: Grant {
                subject: Resource::new("User", "alice"),
                resource: table.clone(),
                access: "unmask".into(),
            },
            remove: false,
        })?;
        let mut check = Check {
            deny: false,
            principal: "alice".into(),
            groups: vec![],
            action: "read_data".into(),
            resource: table.clone(),
        };
        assert!(!store.decide(&check)?.allowed);
        check.action = "unmask".into();
        assert!(store.decide(&check)?.allowed);
        let mut restored: Store = serde_json::from_value(serde_json::to_value(&store)?)?;
        assert_eq!(restored.trino.len(), 1);
        assert_eq!(restored.regions["alice"], "eu");
        restored.mutate(Mutation::Put {
            resource: table.clone(),
            parent: None,
            owner: None,
        })?;
        assert!(restored.trino.is_empty());
        restored.mutate(bind)?;
        restored.mutate(Mutation::Delete { resource: table })?;
        assert!(restored.trino.is_empty());
        Ok(())
    }
    #[test]
    fn malformed_graph_is_an_evaluation_error() {
        let mut store = Store::default();
        let invalid = Resource::new("Invalid!", "bad");
        store.parents.insert(invalid.key(), (invalid, None));
        let check = Check {
            deny: false,
            principal: "alice".into(),
            groups: vec![],
            action: "read_data".into(),
            resource: Resource::new("Table", "one"),
        };
        assert!(store.decide(&check).is_err());
    }
    #[test]
    fn identity_read_is_self_only() -> Result<()> {
        let store = Store::default();
        let mut check = Check {
            deny: false,
            principal: "alice".into(),
            groups: vec![],
            action: "read_self".into(),
            resource: Resource::new("User", "alice"),
        };
        assert!(store.decide(&check)?.allowed);
        check.resource = Resource::new("User", "bob");
        assert!(!store.decide(&check)?.allowed);
        check.resource = Resource::new("Table", "alice");
        assert!(!store.decide(&check)?.allowed);
        Ok(())
    }
    #[test]
    fn inherited_groups_sibling_isolation_and_revoke() -> Result<()> {
        validate_schema()?;
        let mut s = Store::default();
        let ns = Resource::new("Namespace", "a");
        let table = Resource::new("Table", "one");
        s.mutate(Mutation::Put {
            resource: table.clone(),
            parent: Some(ns.clone()),
            owner: None,
        })?;
        let grant = Grant {
            subject: Resource::new("Group", "readers"),
            resource: ns,
            access: "select".into(),
        };
        let mut c = Check {
            deny: false,
            principal: "alice".into(),
            groups: vec!["readers".into()],
            action: "read_data".into(),
            resource: table,
        };
        assert!(!s.decide(&c)?.allowed);
        s.mutate(Mutation::Grant {
            grant: grant.clone(),
            remove: false,
        })?;
        assert!(s.decide(&c)?.allowed);
        let policy_ids = s.decide(&c)?.policies;
        s.grants.insert(
            0,
            Grant {
                subject: Resource::new("User", "unrelated"),
                resource: Resource::new("Table", "elsewhere"),
                access: "select".into(),
            },
        );
        assert_eq!(s.decide(&c)?.policies, policy_ids);
        c.action = "write_data".into();
        assert!(!s.decide(&c)?.allowed);
        c.action = "read_data".into();
        c.resource = Resource::new("Table", "sibling");
        assert!(!s.decide(&c)?.allowed);
        s.mutate(Mutation::Grant {
            grant,
            remove: true,
        })?;
        c.resource = Resource::new("Table", "one");
        assert!(!s.decide(&c)?.allowed);
        Ok(())
    }
}
#[cfg(test)]
mod adversarial;
#[cfg(test)]
mod fixes_4c {
    use super::*;
    fn check(principal: &str, resource: Resource) -> Check {
        Check {
            deny: false,
            principal: principal.into(),
            groups: vec![],
            action: "read_data".into(),
            resource,
        }
    }
    #[test]
    fn f1_control_characters_are_rejected_at_write_time() {
        let mut s = Store::default();
        let t = Resource::new("Table", "t");
        for m in [
            Mutation::Grant {
                grant: Grant {
                    subject: Resource::new("User", "x\u{1}y"),
                    resource: t.clone(),
                    access: "select".into(),
                },
                remove: false,
            },
            Mutation::Put {
                resource: Resource::new("Table", "a\nb"),
                parent: None,
                owner: None,
            },
            Mutation::Put {
                resource: t.clone(),
                parent: None,
                owner: Some("o\u{7f}".into()),
            },
            Mutation::SetRegion {
                principal: "oidc~a".into(),
                region: "e\u{0}u".into(),
            },
            Mutation::Delete {
                resource: Resource::new("Table", ""),
            },
            Mutation::Put {
                resource: Resource::new("Table", "x".repeat(MAX_IDENTIFIER_BYTES + 1)),
                parent: None,
                owner: None,
            },
        ] {
            let text = format!("{m:?}");
            assert!(validate_mutation(&m).is_err(), "{text}");
            assert!(s.mutate(m).is_err(), "{text}");
        }
    }
    #[test]
    fn f1_a_stored_unusual_record_cannot_break_unrelated_decisions() -> Result<()> {
        let mut s = Store::default();
        let t = Resource::new("Table", "t");
        let u = Resource::new("Table", "u");
        s.mutate(Mutation::Put {
            resource: t.clone(),
            parent: None,
            owner: None,
        })?;
        s.mutate(Mutation::Grant {
            grant: Grant {
                subject: Resource::new("User", "oidc~bob"),
                resource: t.clone(),
                access: "select".into(),
            },
            remove: false,
        })?;
        // Records that bypassed write validation (legacy graph): typed UIDs keep
        // them exact, and an unrepresentable kind is skipped, not fatal.
        s.grants.push(Grant {
            subject: Resource::new("User", "x\u{1}y\"\\"),
            resource: u.clone(),
            access: "select".into(),
        });
        s.grants.push(Grant {
            subject: Resource::new("Not A Type", "z"),
            resource: u.clone(),
            access: "select".into(),
        });
        assert!(s.decide(&check("oidc~bob", t.clone()))?.allowed);
        assert!(!s.decide(&check("oidc~bob", u.clone()))?.allowed);
        // A legacy bad record can always be removed, even though it could not be added.
        let legacy = s.grants.last().cloned().unwrap();
        s.mutate(Mutation::Grant {
            grant: legacy.clone(),
            remove: true,
        })?;
        assert!(!s.grants.contains(&legacy));
        s.grants.push(legacy);
        assert!(s.decide(&check("x\u{1}y\"\\", u.clone()))?.allowed);
        assert!(!s.decide(&check("x\u{1}y", u))?.allowed);
        Ok(())
    }
    #[test]
    fn f5_trino_names_are_folded_like_trino_identifiers() -> Result<()> {
        let mut s = Store::default();
        let t = Resource::new("Table", "t");
        s.mutate(Mutation::Put {
            resource: t.clone(),
            parent: None,
            owner: None,
        })?;
        s.mutate(Mutation::BindTrino {
            name: vec!["Iceberg".into(), "Sales".into(), "Orders".into()],
            binding: TrinoBinding {
                resource: t.clone(),
                region_column: None,
                sensitive_column: Some("Email".into()),
            },
        })?;
        let key = serde_json::to_string(&["iceberg", "sales", "orders"])?;
        assert!(s.trino.contains_key(&key), "{:?}", s.trino.keys());
        s.mutate(Mutation::UnbindTrino { resource: t })?;
        assert!(s.trino.is_empty());
        Ok(())
    }
}
