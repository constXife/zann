use super::*;

impl LocalVault {
    pub fn items_list(&self, filter: ItemsFilter, page: Page) -> LocalResult<ItemPage> {
        let context = self.context_gate.read().expect("lock poisoned");
        self.root_key()?;
        let pool = self.pool();
        let Some(storage_id) = *self.storage_id.lock().expect("lock poisoned") else {
            return Ok(empty_page());
        };
        let master_key = self.account_key_for_storage(storage_id)?;
        let selected = *self.vault_id.lock().expect("lock poisoned");
        let vault_id = match selected {
            Some(id) => id,
            None => {
                let vaults = self
                    .runtime
                    .block_on(LocalVaultRepo::new(&pool).list_by_storage(storage_id))
                    .map_err(|err| LocalError::Service(err.to_string()))?;
                if !vaults.is_empty() {
                    return Err(LocalError::InvalidArgument("select a vault".to_string()));
                }
                return Ok(empty_page());
            }
        };
        let services = LocalServices::new(&pool, master_key.as_ref());
        let params = ItemListParams {
            updated: filter.updated,
            query: filter.query,
            limit: Some(page.limit),
            cursor: page.cursor,
            include_deleted: filter.include_deleted,
        };
        // A full-vault read must yield its keys on lock or context change.
        let (operation, cancel) =
            SessionOperation::new(std::time::Instant::now() + std::time::Duration::from_secs(60));
        let _in_flight = self.item_reads.register(operation.operation_id(), cancel);
        let generation = self.context_generation.load(Ordering::SeqCst);
        drop(context);
        let result = self.finish_item_read(
            &operation,
            generation,
            services.list_items(storage_id, vault_id, params),
        )?;
        Ok(ItemPage {
            items: result
                .items
                .into_iter()
                .map(|item| ItemSummary {
                    revision: item.updated_at.to_rfc3339(),
                    id: item.id.to_string(),
                    title: item.name,
                    path: item.path,
                    type_id: item.type_id,
                    subtitle: item.subtitle,
                    search_match: item.search_match,
                    custom_icon: item.custom_icon,
                    favicon_rgba: item.favicon_rgba,
                    card_network: item.card_network,
                    deleted: item.deleted_at.is_some(),
                })
                .collect(),
            next_cursor: result.next_cursor,
            total_count: result.total_count as u64,
            counts: map_counts(result.counts),
        })
    }

    pub fn item_get(&self, id: String) -> LocalResult<ItemDetail> {
        let _context = self.context_gate.read().expect("lock poisoned");
        let master_key = self.account_key()?;
        let _vault_id = self.vault_id()?;
        let pool = self.pool();
        let services = LocalServices::new(&pool, master_key.as_ref());
        let item_id = Uuid::parse_str(&id)
            .map_err(|_| LocalError::InvalidArgument("invalid item id".to_string()))?;
        self.item_detail_in(&services, self.storage_id()?, item_id)
    }

    fn item_detail_in(
        &self,
        services: &LocalServices<'_>,
        storage_id: Uuid,
        item_id: Uuid,
    ) -> LocalResult<ItemDetail> {
        let item = self.runtime_block_on(services.get_item(storage_id, item_id))?;
        let payload_json = serde_json::to_string(&item.payload)
            .map_err(|err| LocalError::Service(err.to_string()))?;
        Ok(ItemDetail {
            id: item.id.to_string(),
            title: item.name,
            path: item.path,
            type_id: item.type_id,
            payload_json,
        })
    }

    pub fn item_create(&self, create: ItemCreate) -> LocalResult<ItemDetail> {
        let _context = self.context_gate.read().expect("lock poisoned");
        let master_key = self.account_key()?;
        let vault_id = self.vault_id()?;
        let pool = self.pool();
        let services = LocalServices::new(&pool, master_key.as_ref());
        let mut payload: EncryptedPayload =
            EncryptedPayload::from_bytes(create.payload_json.as_bytes())
                .map_err(LocalError::InvalidPayload)?;
        // The request is the source of truth. Keeping the encrypted payload's
        // discriminator aligned prevents clients from creating an item whose
        // list type and decrypted type disagree.
        payload.type_id = create.type_id.clone();
        let item_id = self.runtime_block_on(services.put_item(
            self.storage_id()?,
            vault_id,
            create.path,
            create.type_id,
            payload,
        ))?;
        self.item_detail_in(&services, self.storage_id()?, item_id)
    }

    pub fn item_update(&self, id: String, update: ItemUpdate) -> LocalResult<ItemDetail> {
        let _context = self.context_gate.read().expect("lock poisoned");
        let master_key = self.account_key()?;
        let _vault_id = self.vault_id()?;
        let pool = self.pool();
        let services = LocalServices::new(&pool, master_key.as_ref());
        let item_id = Uuid::parse_str(&id)
            .map_err(|_| LocalError::InvalidArgument("invalid item id".to_string()))?;
        let mut payload: EncryptedPayload =
            EncryptedPayload::from_bytes(update.payload_json.as_bytes())
                .map_err(LocalError::InvalidPayload)?;
        payload.type_id = update.type_id.clone();
        self.runtime
            .block_on(services.update_item_by_id(
                self.storage_id()?,
                item_id,
                update.path,
                update.type_id,
                payload,
            ))
            .map_err(|err| LocalError::Service(err.to_string()))?;
        self.item_detail_in(&services, self.storage_id()?, item_id)
    }

    pub fn item_history_list(
        &self,
        id: String,
        limit: u32,
    ) -> LocalResult<Vec<ItemHistorySummary>> {
        let _context = self.context_gate.read().expect("lock poisoned");
        let _master_key = self.account_key()?;
        let vault_id = self.vault_id()?;
        let item_id = Uuid::parse_str(&id)
            .map_err(|_| LocalError::InvalidArgument("invalid item id".to_string()))?;
        let pool = self.pool();
        let item = self
            .runtime
            .block_on(LocalItemRepo::new(&pool).get_by_id(self.storage_id()?, item_id))
            .map_err(|err| LocalError::Service(err.to_string()))?
            .ok_or_else(|| LocalError::InvalidArgument("item not found".to_string()))?;
        if item.vault_id != vault_id {
            return Err(LocalError::InvalidArgument(
                "item is not in the current vault".to_string(),
            ));
        }
        let limit = i64::from(limit.clamp(1, 50));
        let history = self
            .runtime
            .block_on(LocalItemHistoryRepo::new(&pool).list_by_item_limit(
                self.storage_id()?,
                vault_id,
                item_id,
                limit,
            ))
            .map_err(|err| LocalError::Service(err.to_string()))?;
        Ok(history
            .into_iter()
            .map(|entry| ItemHistorySummary {
                id: entry.id.to_string(),
                version: entry.version,
                checksum: entry.checksum,
                change_type: entry.change_type,
                changed_by_name: entry.changed_by_name,
                changed_by_email: entry.changed_by_email,
                created_at: entry.created_at.to_rfc3339(),
                pending: entry.sync_status == HistorySyncStatus::Pending,
            })
            .collect())
    }

    pub fn item_history_get(&self, id: String, entry_id: String) -> LocalResult<ItemHistoryDetail> {
        let _context = self.context_gate.read().expect("lock poisoned");
        let master_key = self.account_key()?;
        let vault_id = self.vault_id()?;
        let item_id = Uuid::parse_str(&id)
            .map_err(|_| LocalError::InvalidArgument("invalid item id".to_string()))?;
        let entry_id = Uuid::parse_str(&entry_id)
            .map_err(|err| LocalError::InvalidArgument(err.to_string()))?;
        let pool = self.pool();
        let history = self
            .runtime
            .block_on(LocalItemHistoryRepo::new(&pool).get_by_item_entry(
                self.storage_id()?,
                item_id,
                entry_id,
            ))
            .map_err(|err| LocalError::Service(err.to_string()))?
            .ok_or_else(|| LocalError::InvalidArgument("history not found".to_string()))?;
        if history.vault_id != vault_id {
            return Err(LocalError::InvalidArgument(
                "item is not in the current vault".to_string(),
            ));
        }
        let services = LocalServices::new(&pool, master_key.as_ref());
        let payload = self.runtime_block_on(services.decrypt_payload_for_item(
            self.storage_id()?,
            vault_id,
            item_id,
            &history.payload_enc,
        ))?;
        let payload_json =
            serde_json::to_string(&payload).map_err(|err| LocalError::Service(err.to_string()))?;
        Ok(ItemHistoryDetail {
            version: history.version,
            checksum: history.checksum,
            payload_json,
        })
    }

    pub fn item_history_restore(
        &self,
        id: String,
        entry_id: String,
        checksum: String,
    ) -> LocalResult<ItemDetail> {
        let _context = self.context_gate.read().expect("lock poisoned");
        let master_key = self.account_key()?;
        let vault_id = self.vault_id()?;
        let item_id = Uuid::parse_str(&id)
            .map_err(|_| LocalError::InvalidArgument("invalid item id".to_string()))?;
        let entry_id = Uuid::parse_str(&entry_id)
            .map_err(|err| LocalError::InvalidArgument(err.to_string()))?;
        let pool = self.pool();
        let item = self
            .runtime
            .block_on(LocalItemRepo::new(&pool).get_by_id(self.storage_id()?, item_id))
            .map_err(|err| LocalError::Service(err.to_string()))?
            .ok_or_else(|| LocalError::InvalidArgument("item not found".to_string()))?;
        if item.vault_id != vault_id {
            return Err(LocalError::InvalidArgument(
                "item is not in the current vault".to_string(),
            ));
        }
        let services = LocalServices::new(&pool, master_key.as_ref());
        self.runtime_block_on(services.restore_item_version(
            self.storage_id()?,
            item_id,
            entry_id,
            &checksum,
        ))?;
        self.item_detail_in(&services, self.storage_id()?, item_id)
    }
}

fn empty_page() -> ItemPage {
    ItemPage {
        items: Vec::new(),
        next_cursor: None,
        total_count: 0,
        counts: ItemCountsView {
            all: 0,
            trash: 0,
            by_type: Vec::new(),
        },
    }
}
