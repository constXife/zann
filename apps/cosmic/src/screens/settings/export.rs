//! Native confirmation form. Authorization and policy enforcement live in LocalVault.
use super::*;
use zann_client::app::local::{
    ExportFactor, ExportPolicy, ExportSecurity, ExportStepUp, PasskeyTargetSummary,
    SessionCancellationHandle, SessionOperation,
};
use zeroize::Zeroize;

#[derive(Default)]
pub(super) struct State {
    security: Option<ExportSecurity>,
    target_policy: Option<ExportPolicy>,
    cxf_mode: bool,
    cxf_targets: Vec<PasskeyTargetSummary>,
    cxf_target_index: Option<usize>,
    visible: bool,
    factor: usize,
    password: String,
    pin: String,
    pending: Option<SessionCancellationHandle>,
    generation: u64,
    error: Option<String>,
}

#[derive(Clone)]
pub enum Message {
    OpenPolicy,
    Loaded(u64, Result<ExportSecurity, String>),
    CxfTarget(usize),
    Factor(usize),
    Password(String),
    Pin(String),
    Submit,
    Cancel,
    Finished(u64, Result<Option<BackupExportReport>, String>),
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExportMessage(<redacted>)")
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl State {
    pub(super) fn cancel(&mut self) {
        if let Some(operation) = self.pending.take() {
            operation.cancel();
        }
        self.generation += 1;
        self.password.zeroize();
        self.pin.zeroize();
        self.visible = false;
        self.cxf_mode = false;
        self.cxf_targets.clear();
        self.cxf_target_index = None;
        self.target_policy = None;
    }

    pub(super) fn is_export_open(&self) -> bool {
        self.visible && self.target_policy.is_none()
    }

    pub(super) fn open_cxf(
        &mut self,
        session: &Session,
        targets: Vec<PasskeyTargetSummary>,
        selected: Option<usize>,
    ) -> Task<Message> {
        let task = self.open(session, None);
        self.cxf_mode = true;
        self.cxf_target_index = if targets.is_empty() {
            None
        } else {
            Some(selected.filter(|&i| i < targets.len()).unwrap_or(0))
        };
        self.cxf_targets = targets;
        task
    }

    pub(super) fn open(
        &mut self,
        session: &Session,
        policy: Option<ExportPolicy>,
    ) -> Task<Message> {
        self.cancel();
        self.visible = true;
        self.security = None;
        self.error = None;
        self.target_policy = policy;
        let generation = self.generation;
        let facade = session.facade();
        cosmic::task::future(async move {
            Message::Loaded(
                generation,
                off_thread(move || facade.export_security().map_err(|e| e.to_string())).await,
            )
        })
    }

    pub(super) fn update(
        &mut self,
        message: Message,
        session: &Session,
    ) -> (Task<Message>, Option<BackupExportReport>) {
        match message {
            Message::OpenPolicy => {
                // The current value is read from the core on each confirmation.
                return (
                    self.open(session, Some(ExportPolicy::PasswordAndHardwareOrBiometric)),
                    None,
                );
            }
            Message::Loaded(generation, result) if generation == self.generation => match result {
                Ok(security) => {
                    if self.target_policy.is_some() {
                        self.target_policy = Some(match security.policy {
                            ExportPolicy::AnyConfiguredFactor => {
                                ExportPolicy::PasswordAndHardwareOrBiometric
                            }
                            ExportPolicy::PasswordAndHardwareOrBiometric => {
                                ExportPolicy::AnyConfiguredFactor
                            }
                        });
                    }
                    self.factor = if security.policy == ExportPolicy::PasswordAndHardwareOrBiometric
                    {
                        if security.hardware_available {
                            1
                        } else {
                            2
                        }
                    } else {
                        0
                    };
                    self.security = Some(security);
                }
                Err(error) => self.error = Some(error),
            },
            Message::CxfTarget(index)
                if self.pending.is_none() && index < self.cxf_targets.len() =>
            {
                self.cxf_target_index = Some(index);
            }
            Message::Password(value) => {
                self.password.zeroize();
                self.password = value;
            }
            Message::Pin(value) => {
                self.pin.zeroize();
                self.pin = value;
            }
            Message::Factor(value) if self.pending.is_none() => self.factor = value,
            Message::Cancel => self.cancel(),
            Message::Submit
                if self.visible && self.pending.is_none() && self.security.is_some() =>
            {
                let cxf_target = if self.cxf_mode {
                    let Some(target) = self
                        .cxf_target_index
                        .and_then(|i| self.cxf_targets.get(i))
                        .map(|row| row.target.clone())
                    else {
                        self.error = Some(t("passkeyExchange.noVaults"));
                        return (Task::none(), None);
                    };
                    Some(target)
                } else {
                    None
                };
                let password =
                    (!self.password.is_empty()).then(|| std::mem::take(&mut self.password));
                let mut pin = zeroize::Zeroizing::new(
                    (!self.pin.is_empty()).then(|| std::mem::take(&mut self.pin)),
                );
                let factor = match self.factor {
                    0 => ExportFactor::DevicePassword,
                    1 => ExportFactor::HardwareKey { pin: pin.take() },
                    _ => ExportFactor::Biometric,
                };
                let proof = ExportStepUp { password, factor };
                let (operation, cancel) = SessionOperation::new(
                    std::time::Instant::now() + std::time::Duration::from_secs(120),
                );
                self.pending = Some(cancel);
                let generation = self.generation;
                let policy = self.target_policy;
                let facade = session.facade();
                return (
                    cosmic::task::future(async move {
                        Message::Finished(
                            generation,
                            async {
                                let auth_facade = facade.clone();
                                let authorization = off_thread(move || {
                                    auth_facade
                                        .authorize_export(proof, operation)
                                        .map_err(|e| e.to_string())
                                })
                                .await?;
                                if let Some(target) = cxf_target {
                                    let response = match file_chooser::save::Dialog::new()
                                        .title(t("passkeyExchange.export"))
                                        .file_name("zann-passkeys.cxf.json".into())
                                        .save_file()
                                        .await
                                    {
                                        Ok(response) => response,
                                        Err(file_chooser::Error::Cancelled) => return Ok(None),
                                        Err(error) => return Err(error.to_string()),
                                    };
                                    let path = response
                                        .url()
                                        .ok_or("The destination has no native path")?
                                        .to_file_path()
                                        .map_err(|()| "The destination has no native path")?;
                                    off_thread(move || {
                                        facade
                                            .passkey_export_cxf(
                                                path.display().to_string(),
                                                target,
                                                authorization,
                                            )
                                            .map(Some)
                                            .map_err(|e| e.to_string())
                                    })
                                    .await
                                } else {
                                    off_thread(move || match policy {
                                        Some(policy) => facade
                                            .set_export_policy(policy, authorization)
                                            .map(|()| None)
                                            .map_err(|e| e.to_string()),
                                        None => facade
                                            .backup_export_file(String::new(), authorization)
                                            .map(Some)
                                            .map_err(|e| e.to_string()),
                                    })
                                    .await
                                }
                            }
                            .await,
                        )
                    }),
                    None,
                );
            }
            Message::Finished(generation, result) if generation == self.generation => {
                self.pending = None;
                match result {
                    Ok(report) => {
                        self.cancel();
                        return (Task::none(), report);
                    }
                    Err(error) => self.error = Some(error),
                }
            }
            _ => {}
        }
        (Task::none(), None)
    }

    pub(super) fn security_view(&self) -> Element<'_, Message> {
        let mut section = widget::settings::section()
            .title(t("export.securityTitle"))
            .add(widget::text::caption(t("export.policyHelp")))
            .add(widget::button::standard(t("export.changePolicy")).on_press(Message::OpenPolicy));
        if self.visible && self.target_policy.is_some() {
            section = section.add(self.form_view());
        }
        section.into()
    }

    pub(super) fn export_view(&self) -> Option<Element<'_, Message>> {
        self.is_export_open().then(|| self.form_view())
    }

    fn form_view(&self) -> Element<'_, Message> {
        let spacing = theme::spacing();
        let mut column = widget::column::with_capacity(10)
            .spacing(spacing.space_xs)
            .width(Length::Fill);

        column = column.push(widget::text::title4(t("export.confirmTitle")));

        if let Some(policy) = self.target_policy {
            column = column.push(widget::text::caption(t(
                if policy == ExportPolicy::PasswordAndHardwareOrBiometric {
                    "export.enableStrict"
                } else {
                    "export.disableStrict"
                },
            )));
        } else if self.cxf_mode {
            column = column.push(widget::text::body(t("export.scopePasskeys")));
            if self.cxf_targets.len() == 1 {
                column = column.push(widget::text::caption(t_args(
                    "passkeyExchange.exportFrom",
                    &[("vault", &self.cxf_targets[0].name)],
                )));
            } else if self.cxf_targets.len() > 1 {
                column = column.push(widget::dropdown(
                    self.cxf_targets
                        .iter()
                        .map(|row| row.name.clone())
                        .collect::<Vec<_>>(),
                    self.cxf_target_index,
                    Message::CxfTarget,
                ));
            }
        } else {
            column = column.push(widget::text::body(t("export.scopeJson")));
        }

        if let Some(security) = self.security {
            column = column.push(widget::text::caption(t(match security.policy {
                ExportPolicy::AnyConfiguredFactor => "export.anyFactor",
                ExportPolicy::PasswordAndHardwareOrBiometric => "export.strictPolicy",
            })));
            let available: Vec<(usize, &'static str)> = [
                (0, "export.password", true),
                (1, "export.hardware", security.hardware_available),
                (2, "export.biometric", security.biometric_available),
            ]
            .into_iter()
            .filter_map(|(index, label, ok)| ok.then_some((index, label)))
            .collect();

            if available.len() > 1 {
                for (index, label) in available {
                    column = column.push(widget::radio(
                        widget::text::body(t(label)),
                        index,
                        Some(self.factor),
                        Message::Factor,
                    ));
                }
            }
            column = column.push(
                widget::text_input::secure_input(
                    t("unlock.devicePassword"),
                    &self.password,
                    None::<Message>,
                    true,
                )
                .on_input(Message::Password),
            );
            if self.factor == 1 {
                column = column.push(
                    widget::text_input::secure_input(
                        t("export.pin"),
                        &self.pin,
                        None::<Message>,
                        true,
                    )
                    .on_input(Message::Pin),
                );
            }
            let confirm_label = if self.target_policy.is_some() {
                t("export.confirm")
            } else {
                t("export.confirmAndSave")
            };
            let mut submit = widget::button::suggested(confirm_label);
            if self.pending.is_none() {
                submit = submit.on_press(Message::Submit);
            }
            column = column.push(
                widget::row::with_capacity(2)
                    .push(submit)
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
        column.into()
    }
}
