//! Backups & Data settings view implementing docs/ux/Backups-Data-Spec.md.
use super::*;

impl State {
    pub(super) fn backups(&self) -> Element<'_, Message> {
        widget::settings::view_column(vec![
            self.encrypted_backup.view().map(Message::EncryptedBackup),
            self.import_section(),
            self.unencrypted_export_section(),
            self.device_recovery_section(),
        ])
        .into()
    }

    fn import_section(&self) -> Element<'_, Message> {
        let spacing = theme::spacing();
        let import_busy = self.busy || self.passkeys.is_busy();

        let mut open_btn = widget::button::standard(t("settings.backups.importOpenAction"));
        if !import_busy {
            open_btn = open_btn.on_press(Message::OpenImport);
        }

        let mut section = widget::settings::section()
            .title(t("settings.backups.importSectionTitle"))
            .add(
                widget::settings::item::builder(t("settings.backups.importFromFile"))
                    .description(t("settings.backups.importSectionDesc"))
                    .control(open_btn),
            );

        if self.import_open {
            let mut column = widget::column::with_capacity(12)
                .spacing(spacing.space_xs)
                .width(Length::Fill);

            let formats = ImportFormat::ALL
                .iter()
                .map(|fmt| import_format_label(*fmt))
                .collect::<Vec<_>>();
            column = column
                .push(widget::text::caption(t("passkeyExchange.format")))
                .push(widget::dropdown(
                    formats,
                    Some(self.import_format.index()),
                    Message::SelectImportFormat,
                ));

            match self.import_format {
                ImportFormat::ApplePasswordsCsv => {
                    column = column.push(self.apple_import_controls());
                }
                _ => {
                    column = column.push(self.passkey_import_controls());
                }
            }
            section = section.add(column);
        } else {
            if let Some(report) = self.apple_imported.as_ref() {
                let imported = report.imported_items.to_string();
                let renamed = report.renamed_items.to_string();
                let invalid = report.skipped_invalid.to_string();
                section = section.add(
                    widget::column::with_capacity(3)
                        .spacing(spacing.space_xxs)
                        .push(widget::text::body(t("settings.backups.importAppleSuccess")))
                        .push(widget::text::caption(t_args(
                            "settings.backups.importAppleCounts",
                            &[("imported", &imported), ("renamed", &renamed)],
                        )))
                        .push(widget::text::caption(t_args(
                            "settings.backups.importAppleInvalid",
                            &[("skipped", &invalid)],
                        ))),
                );
            } else if let Some(report) = self.passkeys.report() {
                section = section.add(widget::text::body(t_args(
                    "passkeyExchange.result",
                    &[
                        ("count", &report.imported.to_string()),
                        ("skipped", &report.skipped_existing.to_string()),
                    ],
                )));
            }
        }

        section.into()
    }

    fn apple_import_controls(&self) -> Element<'_, Message> {
        let spacing = theme::spacing();
        let mut column = widget::column::with_capacity(10)
            .spacing(spacing.space_xs)
            .width(Length::Fill);
        let selected_idx = self
            .storages
            .iter()
            .position(|storage| storage.id == self.import_target_storage_id);
        let target = selected_idx.and_then(|i| self.storages.get(i));

        if self.storages.len() == 1 {
            column = column.push(widget::text::caption(t_args(
                "settings.backups.importAppleTarget",
                &[("storage", &self.storages[0].name)],
            )));
        } else if self.storages.len() > 1 {
            column = column
                .push(widget::text::caption(t(
                    "settings.backups.importTargetLabel",
                )))
                .push(widget::dropdown(
                    self.storages
                        .iter()
                        .map(|s| {
                            zann_ui_core::sync_status::storage_context_label(
                                &s.name,
                                s.server_url.as_deref(),
                                s.account_name.as_deref(),
                            )
                        })
                        .collect::<Vec<_>>(),
                    selected_idx,
                    Message::SelectImportStorage,
                ));
        } else {
            column = column.push(widget::text::caption(t(
                "settings.backups.importAppleTargetMissing",
            )));
        }

        if let Some(selection) = self.apple_selection.as_ref() {
            let total = selection.preflight.total_rows.to_string();
            let importable = selection.preflight.importable_items.to_string();
            column = column
                .push(widget::text::caption(t_args(
                    "settings.backups.importAppleSelected",
                    &[("path", &selection.path)],
                )))
                .push(widget::text::body(t_args(
                    "settings.backups.importApplePreview",
                    &[("total", &total), ("importable", &importable)],
                )));
            if selection.preflight.duplicate_rows > 0 {
                let duplicates = selection.preflight.duplicate_rows.to_string();
                column = column.push(widget::text::caption(t_args(
                    "settings.backups.importAppleDuplicates",
                    &[("count", &duplicates)],
                )));
            }
            if selection.preflight.invalid_rows > 0 {
                let invalid = selection.preflight.invalid_rows.to_string();
                column = column.push(widget::text::caption(t_args(
                    "settings.backups.importAppleInvalidPreview",
                    &[("count", &invalid)],
                )));
            }
            column = column.push(widget::text::caption(t(
                "settings.backups.importPlainReminder",
            )));

            let mut confirm = widget::button::suggested(if self.busy {
                t("common.loading")
            } else {
                t("settings.backups.importAppleConfirm")
            });
            let mut choose_another =
                widget::button::standard(t("settings.backups.importAppleCancel"));
            let mut cancel = widget::button::standard(t("common.cancel"));
            if !self.busy {
                if target.is_some() {
                    confirm = confirm.on_press(Message::ImportApplePasswords);
                }
                choose_another = choose_another.on_press(Message::ChooseApplePasswords);
                cancel = cancel.on_press(Message::CloseImport);
            }
            column = column.push(
                widget::row::with_capacity(3)
                    .push(confirm)
                    .push(choose_another)
                    .push(cancel)
                    .spacing(spacing.space_xs),
            );
        } else {
            let mut choose = widget::button::standard(if self.busy {
                t("common.loading")
            } else {
                t("settings.backups.chooseFile")
            });
            let mut cancel = widget::button::standard(t("common.cancel"));
            if !self.busy {
                if target.is_some() {
                    choose = choose.on_press(Message::ChooseApplePasswords);
                }
                cancel = cancel.on_press(Message::CloseImport);
            }
            column = column.push(
                widget::row::with_capacity(2)
                    .push(choose)
                    .push(cancel)
                    .spacing(spacing.space_xs),
            );
        }
        column.into()
    }

    fn passkey_import_controls(&self) -> Element<'_, Message> {
        let spacing = theme::spacing();
        let mut column = widget::column::with_capacity(10)
            .spacing(spacing.space_xs)
            .width(Length::Fill);
        let targets = self.passkeys.targets();
        let busy = self.passkeys.is_busy();

        if !self.passkeys.targets_loaded() {
            column = column.push(widget::text::caption(t("common.loading")));
        } else if targets.is_empty() {
            column = column.push(widget::text::caption(t("passkeyExchange.noVaults")));
        } else if targets.len() == 1 {
            column = column.push(widget::text::caption(t_args(
                "passkeyExchange.targetSingle",
                &[("vault", &targets[0].name)],
            )));
        } else {
            column = column
                .push(widget::text::caption(t("passkeyExchange.target")))
                .push(widget::dropdown(
                    targets
                        .iter()
                        .map(|row| row.name.clone())
                        .collect::<Vec<_>>(),
                    self.passkeys.selected_target_index(),
                    |idx| Message::Passkey(passkey::Message::Target(idx)),
                ));
        }

        if let Some(preview) = self.passkeys.preview() {
            if let Some(path) = self.passkeys.selected_path() {
                column = column.push(widget::text::caption(t_args(
                    "settings.backups.importAppleSelected",
                    &[("path", path)],
                )));
            }
            column = column
                .push(widget::text::body(t_args(
                    "passkeyExchange.preview",
                    &[
                        ("count", &preview.credentials.to_string()),
                        ("ignored", &preview.ignored_records.to_string()),
                    ],
                )))
                .push(widget::text::caption(t(
                    "settings.backups.importPlainReminder",
                )));

            let mut import = widget::button::suggested(if busy {
                t("common.loading")
            } else {
                t("passkeyExchange.import")
            });
            let mut choose_another =
                widget::button::standard(t("settings.backups.importAppleCancel"));
            let mut cancel = widget::button::standard(t("common.cancel"));
            if !busy {
                if self.passkeys.target().is_some() {
                    import = import.on_press(Message::Passkey(passkey::Message::Import));
                }
                choose_another =
                    choose_another.on_press(Message::Passkey(passkey::Message::Choose));
                cancel = cancel.on_press(Message::CloseImport);
            }
            column = column.push(
                widget::row::with_capacity(3)
                    .push(import)
                    .push(choose_another)
                    .push(cancel)
                    .spacing(spacing.space_xs),
            );
        } else {
            let mut choose = widget::button::standard(if busy {
                t("common.loading")
            } else {
                t("settings.backups.chooseFile")
            });
            let mut cancel = widget::button::standard(t("common.cancel"));
            if !busy {
                if self.passkeys.target().is_some() {
                    choose = choose.on_press(Message::Passkey(passkey::Message::Choose));
                }
                cancel = cancel.on_press(Message::CloseImport);
            }
            column = column.push(
                widget::row::with_capacity(2)
                    .push(choose)
                    .push(cancel)
                    .spacing(spacing.space_xs),
            );
        }

        if let Some(error) = self.passkeys.error() {
            column = column.push(widget::text::caption(error));
        }
        column.into()
    }

    fn unencrypted_export_section(&self) -> Element<'_, Message> {
        let mut export_json = widget::button::standard(if self.busy {
            t("common.loading")
        } else {
            t("settings.backups.exportButton")
        });
        if !self.busy {
            export_json = export_json.on_press(Message::Export);
        }

        let mut export_passkeys = widget::button::standard(if self.busy {
            t("common.loading")
        } else {
            t("settings.backups.exportButton")
        });
        if !self.busy && !self.passkeys.targets().is_empty() {
            export_passkeys = export_passkeys.on_press(Message::ExportPasskeys);
        }

        let mut section = widget::settings::section()
            .title(t("settings.backups.unencryptedExportTitle"))
            .add(widget::text::caption(t(
                "settings.backups.unencryptedExportDesc",
            )))
            .add(
                widget::settings::item::builder(t("settings.backups.exportJsonTitle"))
                    .description(t("settings.backups.exportJsonDesc"))
                    .control(export_json),
            )
            .add(
                widget::settings::item::builder(t("settings.backups.exportPasskeysTitle"))
                    .description(t("settings.backups.exportPasskeysDesc"))
                    .control(export_passkeys),
            );

        if let Some(form) = self.export.export_view() {
            section = section.add(form.map(Message::ExportStepUp));
        } else if let Some(report) = self.exported.as_ref() {
            section = section.add(widget::text::caption(t_args(
                "settings.backups.exportedSummary",
                &[
                    ("count", &report.items_count.to_string()),
                    ("path", &report.path),
                ],
            )));
        }

        section.into()
    }

    fn device_recovery_section(&self) -> Element<'_, Message> {
        let spacing = theme::spacing();

        let snapshot_desc = match self.snapshots.first() {
            Some(latest) => t_args(
                "settings.backups.lastSnapshot",
                &[("date", &latest.created_at)],
            ),
            None => t("settings.backups.noSnapshots"),
        };
        let mut take_snapshot = widget::button::standard(if self.busy {
            t("common.loading")
        } else {
            t("settings.backups.takeSnapshot")
        });
        if !self.busy {
            take_snapshot = take_snapshot.on_press(Message::Snapshot);
        }

        let mut section = widget::settings::section()
            .title(t("settings.backups.recoveryTitle"))
            .add(widget::text::caption(t("settings.backups.recoveryDesc")))
            .add(
                widget::settings::item::builder(t("settings.backups.snapshotsTitle"))
                    .description(snapshot_desc)
                    .control(take_snapshot),
            );

        if let Some(confirming) = self.confirming.as_ref() {
            section = section.add(
                widget::column::with_capacity(3)
                    .spacing(spacing.space_xs)
                    .push(widget::text::body(t_args(
                        "settings.backups.restoreSnapshotConfirm",
                        &[("date", &confirming.created_at)],
                    )))
                    .push(widget::text::caption(t(
                        "settings.backups.restoreSnapshotUndo",
                    )))
                    .push(
                        widget::row::with_capacity(2)
                            .push(
                                widget::button::destructive(t("settings.backups.restoreAction"))
                                    .on_press(Message::ConfirmRestore(confirming.path.clone())),
                            )
                            .push(
                                widget::button::standard(t("common.cancel"))
                                    .on_press(Message::CancelRestore),
                            )
                            .spacing(spacing.space_xs),
                    ),
            );
        } else if !self.snapshots.is_empty() {
            let mut list = widget::column::with_capacity(self.snapshots.len().min(5))
                .spacing(spacing.space_xxs);
            for entry in self.snapshots.iter().take(5) {
                let mut restore = widget::button::text(t("settings.backups.restoreAction"));
                if !self.busy {
                    restore = restore.on_press(Message::AskRestore(Box::new(entry.clone())));
                }
                list = list.push(
                    widget::row::with_capacity(2)
                        .push(
                            widget::text::caption(format!(
                                "{} · {} KiB",
                                entry.created_at,
                                entry.size_bytes / 1024
                            ))
                            .width(Length::Fill),
                        )
                        .push(restore)
                        .align_y(Alignment::Center),
                );
            }
            section = section.add(list);
        }

        let mut verify = widget::button::standard(if self.busy {
            t("common.loading")
        } else {
            t("settings.backups.checkIntegrity")
        });
        if !self.busy {
            verify = verify.on_press(Message::Verify);
        }
        let integrity_desc = match self.verified.as_ref() {
            None => t("settings.backups.integrityDesc"),
            Some(report) if report.problems.is_empty() && report.database_ok => t_args(
                "settings.backups.integrityOk",
                &[
                    ("items", &report.items_ok.to_string()),
                    ("vaults", &report.vaults_checked.to_string()),
                ],
            ),
            Some(report) => t_args(
                "settings.backups.integrityProblems",
                &[
                    ("ok", &report.items_ok.to_string()),
                    ("checked", &report.items_checked.to_string()),
                    ("problems", &report.problems.len().to_string()),
                ],
            ),
        };
        section = section.add(
            widget::settings::item::builder(t("settings.backups.integrityTitle"))
                .description(integrity_desc)
                .control(verify),
        );

        if let Some(report) = self.verified.as_ref() {
            if !report.problems.is_empty() || !report.database_ok {
                let mut problems = widget::column::with_capacity(report.problems.len().min(5))
                    .spacing(spacing.space_xxs);
                for problem in report.problems.iter().take(5) {
                    problems = problems.push(widget::text::caption(format!(
                        "{} — {}",
                        problem.item_path.clone().unwrap_or_else(|| problem
                            .vault_name
                            .clone()
                            .unwrap_or_else(|| "database".to_string())),
                        problem.kind
                    )));
                }
                section = section.add(problems);
            }
        }

        section.into()
    }
}

fn import_format_label(format: ImportFormat) -> String {
    match format {
        ImportFormat::ApplePasswordsCsv => t("settings.backups.formatAppleCsv"),
        ImportFormat::PasskeyCxf => t("settings.backups.formatPasskeyCxf"),
        ImportFormat::PasskeyBitwarden => t("settings.backups.formatPasskeyBitwarden"),
        ImportFormat::PasskeyKeepassXc => t("settings.backups.formatPasskeyKeepassXc"),
        ImportFormat::PasskeyKeepassXml => t("settings.backups.formatPasskeyKeepassXml"),
    }
}
