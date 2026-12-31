use super::*;

impl Binding {
    pub(super) fn inventory_page(
        &self,
        store: &impl Dictionary,
        id: &str,
    ) -> Result<InventoryPage, Error> {
        let value = object(store, self.stage, Role::Inventory, id)?;
        if value.get("next").is_none() {
            return Err(Error::InventoryMismatch);
        }
        let page: InventoryPage =
            serde_json::from_value(value).map_err(|_| Error::InventoryMismatch)?;
        page.check()?;
        Ok(page)
    }
}

/// The private position is not a request type. At most one inventory block is
/// needed to reconstruct the current public frontier and visited commitments.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    binding: Binding,
    first: ResourceId,
    current: Option<String>,
    offset: usize,
    prior_count: usize,
    previous: Option<String>,
    version: u64,
    receipt: Value,
}

// A linked inventory commits to all remaining blocks. Link completed blocks
// in reverse order so a commit never has to rehash the earlier visited ids.
fn link(root: Option<String>, other: Option<&str>) -> Result<Option<String>, Error> {
    match (root, other) {
        (root, None) => Ok(root),
        (None, Some(id)) => Ok(Some(id.to_owned())),
        (Some(root), Some(id)) => {
            let bytes = transport::canonical(&json!({"root":root,"link":id}))
                .map_err(|_| Error::Recovery)?;
            Ok(Some(version(&bytes)))
        }
    }
}

fn roots(
    page: &InventoryPage,
    offset: usize,
    previous: Option<&str>,
) -> Result<(Option<String>, Option<String>), Error> {
    let (done, todo) = page.pages.split_at_checked(offset).ok_or(Error::Recovery)?;
    let visited = dispatch::ordered_root(done.iter().map(|id| (id, true)))?;
    let frontier =
        dispatch::ordered_root(todo.iter().map(|id| (id, json!({"depth":1,"page":id}))))?;
    Ok((link(visited, previous)?, link(frontier, page.next.as_deref())?))
}

impl Verification {
    pub(super) fn new(binding: Binding, first: ResourceId) -> Result<Self, Error> {
        let current = Some(binding.inventory.clone());
        let receipt = Self::initial(&binding, first)?;
        Ok(Self {
            binding,
            first,
            current,
            offset: 0,
            prior_count: 0,
            previous: None,
            version: 0,
            receipt,
        })
    }

    fn initial(b: &Binding, first: ResourceId) -> Result<Value, Error> {
        let frontier = dispatch::ordered_root([(first, json!({"depth":0,"page":b.inventory}))])?;
        Ok(json!({"operation":b.operation,"manifest":b.manifest,"inventory":b.inventory,
            "frontier":frontier,"visited":null,"offset":0,"phase":"inventory","version":0}))
    }

    fn proof(&self) -> Value {
        let b = &self.binding;
        json!({"operation":b.operation,"manifest":b.manifest,"inventory":b.inventory,
            "checkpoint":b.checkpoint,"phase":"verified"})
    }

    fn progress(&self, visited: Option<String>, frontier: Option<String>) -> Value {
        let b = &self.binding;
        json!({"operation":b.operation,"manifest":b.manifest,"inventory":b.inventory,
            "version":self.version,"offset":self.prior_count + self.offset,"phase":"walk",
            "frontier":frontier,"visited":visited})
    }

    /// Read this after a lost reply. A proof replaces the cursor on completion.
    pub fn receipt(&self) -> &Value {
        &self.receipt
    }

    pub fn complete(&self) -> bool {
        self.current.is_none()
    }

    /// Resolve a changed page through the admitted publication, never through
    /// the dictionary alone. The store authorizes the operation before this call.
    pub fn page(
        &self,
        store: &impl Dictionary,
        index: &impl Scratch,
        role: Role,
        id: &str,
        expected_kind: &str,
    ) -> Result<Value, Error> {
        if !transport::valid_hash(id) {
            return Err(Error::NotReachable);
        }
        let roles =
            index.get(&format!("{}:p:{id}", self.binding.manifest))?.ok_or(Error::NotReachable)?;
        if !roles.as_array().ok_or(Error::Recovery)?.contains(&json!(role)) {
            return Err(Error::NotReachable);
        }
        let page = object(store, self.binding.stage, role, id)?;
        if page.get("kind").and_then(Value::as_str) != Some(expected_kind) {
            return Err(Error::WrongKind);
        }
        Ok(page)
    }

    /// Compare against the last committed receipt, not client-supplied progress.
    /// The transaction record must also authenticate the private position and pins.
    pub fn validate(&self, store: &impl Dictionary, committed: &Value) -> Result<(), Error> {
        if committed != &self.receipt
            || self.version > 4096 * 257
            || self.prior_count > 4096 * 256
            || self.offset > 256
        {
            return Err(Error::Recovery);
        }
        let expected = match self.current.as_deref() {
            None if self.offset == 0 && self.previous.is_none() && self.prior_count == 0 => {
                self.proof()
            }
            None => return Err(Error::Recovery),
            Some(id) if self.version == 0 => {
                if id != self.binding.inventory
                    || self.offset != 0
                    || self.previous.is_some()
                    || self.prior_count != 0
                {
                    return Err(Error::Recovery);
                }
                Self::initial(&self.binding, self.first)?
            }
            Some(id) if self.offset == 0 => self.progress(self.previous.clone(), Some(id.into())),
            Some(id) => {
                let page = self.binding.inventory_page(store, id)?;
                if self.offset >= page.pages.len() {
                    return Err(Error::Recovery);
                }
                let (done, todo) = roots(&page, self.offset, self.previous.as_deref())?;
                self.progress(done, todo)
            }
        };
        if expected != *committed {
            return Err(Error::Recovery);
        }
        Ok(())
    }

    /// One linked inventory block plus at most three page reads, and at most
    /// 256 immutable version receipts. A stale request changes no state.
    pub fn advance(
        &mut self,
        store: &impl Dictionary,
        index: &impl Scratch,
        request: &VerifyInventory,
    ) -> Result<&Value, Error> {
        let b = &self.binding;
        let current = self.current.as_deref().ok_or(Error::StaleCursor)?;
        if request.operation != b.operation
            || request.manifest != b.manifest
            || request.expected_version != self.version
            || !(1..=MAX_COUNTER).contains(&request.limit)
        {
            return Err(Error::StaleCursor);
        }
        let page = b.inventory_page(store, current)?;
        let mut offset = self.offset;
        let mut remaining = request.limit.min(3) as usize;
        for id in page.pages.get(offset..).ok_or(Error::Recovery)? {
            if remaining == 0 {
                break;
            }
            let roles = index.get(&format!("{}:p:{id}", b.manifest))?.ok_or(Error::Recovery)?;
            let roles = roles.as_array().filter(|v| !v.is_empty()).ok_or(Error::Recovery)?;
            // Admission already checked every typed edge. All roles for one
            // digest share the same immutable bytes within this stage.
            let role = Role::deserialize(roles.first().ok_or(Error::Recovery)?)
                .map_err(|_| Error::Recovery)?;
            object(store, b.stage, role, id)?;
            remaining -= 1;
            offset += 1;
        }
        let at_end = offset == page.pages.len();
        if at_end {
            for id in &page.versions {
                let length =
                    index.get(&format!("{}:v:{id}", b.manifest))?.ok_or(Error::Recovery)?;
                if length != store.version_length(b.stage, Role::Resources, id)? {
                    return Err(Error::ImmutableConflict);
                }
            }
        }
        if at_end && page.next.is_none() {
            self.current = None;
            self.offset = 0;
            self.previous = None;
            self.prior_count = 0;
            self.receipt = self.proof();
        } else {
            let (visited, frontier) = roots(&page, offset, self.previous.as_deref())?;
            self.version += 1;
            if at_end {
                self.current = page.next;
                self.prior_count += offset;
                self.offset = 0;
                self.previous.clone_from(&visited);
            } else {
                self.offset = offset;
            }
            self.receipt = self.progress(visited, frontier);
        }
        Ok(&self.receipt)
    }
}
