use super::*;

impl State {
    pub(in crate::screens::settings) fn view(&self) -> Element<'_, Message> {
        let mut create_btn = widget::button::suggested(t("backup.createAction"));
        let mut restore_btn = widget::button::standard(t("backup.restoreAction"));
        if !self.busy {
            create_btn = create_btn.on_press(Message::Export);
            restore_btn = restore_btn.on_press(Message::Restore);
        }

        let mut section = widget::settings::section()
            .title(t("backup.sectionTitle"))
            .add(widget::text::caption(t("backup.sectionDesc")))
            .add(
                widget::settings::item::builder(t("backup.encryptedTitle"))
                    .description(t("backup.createDesc"))
                    .control(create_btn),
            )
            .add(
                widget::settings::item::builder(t("backup.restoreTitle"))
                    .description(t("backup.restoreDesc"))
                    .control(restore_btn),
            );

        if let Some(inline) = self.inline_view() {
            section = section.add(inline);
        }

        section.into()
    }

    fn inline_view(&self) -> Option<Element<'_, Message>> {
        if !self.visible {
            return None;
        }
        let spacing = theme::spacing();
        let mut column = widget::column::with_capacity(14)
            .spacing(spacing.space_xs)
            .width(Length::Fill);

        if let Some(report) = &self.report {
            column = column
                .push(widget::text::body(report))
                .push(widget::button::standard(t("common.done")).on_press(Message::Cancel));
            return Some(column.into());
        }

        if let Some(inspection) = &self.inspection {
            column = column.push(widget::text::body(t_args(
                "backup.verified",
                &[("count", &inspection.items_count.to_string())],
            )));
            if inspection.storages.len() == 1 {
                column = column.push(widget::text::caption(t_args(
                    "backup.sourceSingle",
                    &[("storage", &inspection.storages[0].name)],
                )));
            } else if inspection.storages.len() > 1 {
                column =
                    column
                        .push(widget::text::caption(t("backup.source")))
                        .push(widget::dropdown(
                            inspection
                                .storages
                                .iter()
                                .map(|s| s.name.clone())
                                .collect::<Vec<_>>(),
                            self.source,
                            Message::Source,
                        ));
            }
            if self.targets.len() == 1 {
                let target_label = storage_label(&self.targets[0]);
                column = column.push(widget::text::caption(t_args(
                    "backup.targetSingle",
                    &[("storage", &target_label)],
                )));
            } else if self.targets.len() > 1 {
                column =
                    column
                        .push(widget::text::caption(t("backup.target")))
                        .push(widget::dropdown(
                            self.targets.iter().map(storage_label).collect::<Vec<_>>(),
                            self.target,
                            Message::Target,
                        ));
            }
            let mut restore = widget::button::suggested(t("backup.restore"));
            if !self.busy && self.handle.is_some() && self.source.is_some() && self.target.is_some()
            {
                restore = restore.on_press(Message::Import);
            }
            column = column.push(
                widget::row::with_capacity(2)
                    .push(restore)
                    .push(widget::button::standard(t("common.done")).on_press(Message::Cancel))
                    .spacing(spacing.space_xs),
            );
        } else if self.restoring {
            if let Some(path) = &self.path {
                column = column.push(widget::text::caption(t_args(
                    "settings.backups.importAppleSelected",
                    &[("path", path)],
                )));
            }
            if self.recipients.len() == 1 {
                column = column.push(widget::text::caption(t_args(
                    "backup.unlockMethodSingle",
                    &[("method", &label(self.recipients[0].kind))],
                )));
            } else if self.recipients.len() > 1 {
                column = column
                    .push(widget::text::caption(t("backup.selectRecipient")))
                    .push(widget::dropdown(
                        self.recipients
                            .iter()
                            .map(|r| format!("{} {}", label(r.kind), r.index + 1))
                            .collect::<Vec<_>>(),
                        self.slot,
                        Message::Slot,
                    ));
            }
            if let Some(slot) = self.slot.and_then(|i| self.recipients.get(i)) {
                column = column.push(self.credentials(slot.kind));
                let mut open = widget::button::suggested(t("backup.open"));
                if !self.busy {
                    open = open.on_press(Message::Unlock);
                }
                column = column.push(
                    widget::row::with_capacity(2)
                        .push(open)
                        .push(
                            widget::button::standard(t("common.cancel")).on_press(Message::Cancel),
                        )
                        .spacing(spacing.space_xs),
                );
            } else {
                column = column
                    .push(widget::button::standard(t("common.cancel")).on_press(Message::Cancel));
            }
        } else if let Some(caps) = &self.capabilities {
            column = column.push(widget::text::caption(t("backup.portableHelp")));
            if caps.recipients.len() == 1 {
                column = column.push(widget::text::caption(t_args(
                    "backup.unlockMethodSingle",
                    &[("method", &label(caps.recipients[0]))],
                )));
            } else if caps.recipients.len() > 1 {
                column = column.push(widget::dropdown(
                    caps.recipients
                        .iter()
                        .map(|kind| label(*kind))
                        .collect::<Vec<_>>(),
                    Some(self.kind),
                    Message::Kind,
                ));
            }
            if let Some(kind) = self.current_kind() {
                column = column.push(self.credentials(kind));
            }
            for recipient in &self.recipients {
                column = column.push(widget::text::caption(format!(
                    "{}. {}",
                    recipient.index + 1,
                    label(recipient.kind)
                )));
            }
            let add_label = if self.recipients.is_empty() {
                t("backup.addRecipient")
            } else {
                t("backup.addAnotherRecipient")
            };
            let mut add = widget::button::standard(add_label);
            if self.can_add_recipient() {
                add = add.on_press(Message::Add);
            }
            let mut save = widget::button::suggested(t("backup.save"));
            if self.can_save() {
                save = save.on_press(Message::Save);
            }
            column = column.push(
                widget::row::with_capacity(3)
                    .push(save)
                    .push(add)
                    .push(widget::button::standard(t("common.cancel")).on_press(Message::Cancel))
                    .spacing(spacing.space_xs),
            );
        } else {
            column = column
                .push(widget::text::caption(t("common.loading")))
                .push(widget::button::standard(t("common.cancel")).on_press(Message::Cancel));
        }

        if let Some(error) = &self.error {
            column = column.push(widget::text::caption(error));
        }
        if self.busy {
            column = column.push(widget::text::caption(t("common.loading")));
        }
        Some(column.into())
    }

    fn credentials(&self, kind: BackupRecipientKind) -> Element<'_, Message> {
        let spacing = theme::spacing();
        match kind {
            BackupRecipientKind::Passphrase => widget::text_input::secure_input(
                t("backup.passphrase"),
                &self.phrase,
                None::<Message>,
                true,
            )
            .on_input(Message::Phrase)
            .into(),
            BackupRecipientKind::Hardware => widget::column::with_capacity(3)
                .spacing(spacing.space_xs)
                .push(widget::text::caption(t("backup.hardwareHelp")))
                .push(
                    widget::text_input::secure_input(
                        t("export.pin"),
                        &self.pin,
                        None::<Message>,
                        true,
                    )
                    .on_input(Message::Pin),
                )
                .push(
                    widget::toggler(self.built_in_uv)
                        .label(t("backup.builtInUV"))
                        .on_toggle(Message::BuiltInUV),
                )
                .into(),
            BackupRecipientKind::Biometric => {
                widget::text::caption(t("backup.biometricHelp")).into()
            }
        }
    }
}

fn storage_label(storage: &StorageSummary) -> String {
    zann_ui_core::sync_status::storage_context_label(
        &storage.name,
        storage.server_url.as_deref(),
        storage.account_name.as_deref(),
    )
}

fn label(kind: BackupRecipientKind) -> String {
    t(match kind {
        BackupRecipientKind::Passphrase => "backup.passphrase",
        BackupRecipientKind::Hardware => "export.hardware",
        BackupRecipientKind::Biometric => "export.biometric",
    })
}
