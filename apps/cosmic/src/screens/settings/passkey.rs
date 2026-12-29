//! Passkey exchange state; all admission/parsing belongs to native core.
use super::*;
use zann_client::app::local::{
    PasskeyExchangeFormat, PasskeyImportPreview, PasskeyImportReport, PasskeyTarget,
    PasskeyTargetSummary, SessionCancellationHandle, SessionOperation,
};

#[derive(Default)]
pub(super) struct State {
    targets: Vec<PasskeyTargetSummary>,
    targets_loaded: bool,
    target: Option<usize>,
    format: usize,
    path: Option<String>,
    preview: Option<PasskeyImportPreview>,
    report: Option<PasskeyImportReport>,
    error: Option<String>,
    busy: bool,
    generation: u64,
    cancellation: Option<SessionCancellationHandle>,
}

#[derive(Clone, Debug)]
pub enum Message {
    Targets(u64, Result<Vec<PasskeyTargetSummary>, String>),
    Target(usize),
    Format(usize),
    Choose,
    Chosen(u64, Result<Option<(String, PasskeyImportPreview)>, String>),
    Import,
    Imported(u64, Result<PasskeyImportReport, String>),
}

impl State {
    /// Cancels in-flight import/preflight and clears draft selection while
    /// keeping the auto-loaded personal vault list warm.
    pub(super) fn cancel(&mut self) {
        self.generation += 1;
        if let Some(cancel) = self.cancellation.take() {
            cancel.cancel();
        }
        self.path = None;
        self.preview = None;
        self.error = None;
        self.busy = false;
    }

    pub(super) fn clear_report(&mut self) {
        self.report = None;
    }

    pub(super) fn load_targets(&mut self, session: &Session) -> Task<Message> {
        let facade = session.facade();
        let generation = self.generation;
        cosmic::task::future(async move {
            Message::Targets(
                generation,
                off_thread(move || facade.passkey_targets().map_err(|e| e.to_string())).await,
            )
        })
    }

    pub(super) fn ensure_targets(&mut self, session: &Session) -> Task<Message> {
        if self.targets_loaded || self.busy {
            return Task::none();
        }
        self.load_targets(session)
    }

    pub(super) fn targets(&self) -> &[PasskeyTargetSummary] {
        &self.targets
    }

    pub(super) fn targets_loaded(&self) -> bool {
        self.targets_loaded
    }

    pub(super) fn selected_target_index(&self) -> Option<usize> {
        self.target
    }

    pub(super) fn target(&self) -> Option<PasskeyTarget> {
        self.target
            .and_then(|i| self.targets.get(i))
            .map(|t| t.target.clone())
    }

    pub(super) fn preview(&self) -> Option<&PasskeyImportPreview> {
        self.preview.as_ref()
    }

    pub(super) fn selected_path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    pub(super) fn report(&self) -> Option<&PasskeyImportReport> {
        self.report.as_ref()
    }

    pub(super) fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub(super) fn is_busy(&self) -> bool {
        self.busy
    }

    pub(super) fn set_format(&mut self, index: usize) {
        if self.format != index {
            self.format = index;
            self.preview = None;
            self.path = None;
            self.error = None;
        }
    }

    pub(super) fn update(&mut self, message: Message, session: &Session) -> Task<Message> {
        let facade = session.facade();
        let generation = self.generation;
        match message {
            Message::Targets(epoch, result) if epoch == generation => {
                self.targets_loaded = true;
                match result {
                    Ok(rows) => {
                        self.target = if rows.is_empty() {
                            None
                        } else {
                            Some(self.target.filter(|&i| i < rows.len()).unwrap_or(0))
                        };
                        self.targets = rows;
                    }
                    Err(error) => self.error = Some(error),
                }
            }
            Message::Target(index) if !self.busy && index < self.targets.len() => {
                self.target = Some(index);
            }
            Message::Format(index) if !self.busy => self.set_format(index),
            Message::Choose if !self.busy => {
                self.busy = true;
                self.error = None;
                self.preview = None;
                self.report = None;
                let format = exchange_format(self.format);
                return cosmic::task::future(async move {
                    let result = match file_chooser::open::Dialog::new()
                        .title(t("passkeyExchange.choose"))
                        .open_file()
                        .await
                    {
                        Ok(response) => match response.url().to_file_path() {
                            Ok(path) => {
                                off_thread(move || {
                                    let path = path.display().to_string();
                                    facade
                                        .passkey_preflight_file(path.clone(), format)
                                        .map(|preview| Some((path, preview)))
                                        .map_err(|e| e.to_string())
                                })
                                .await
                            }
                            Err(()) => Err("The selected file has no native path".into()),
                        },
                        Err(file_chooser::Error::Cancelled) => Ok(None),
                        Err(error) => Err(error.to_string()),
                    };
                    Message::Chosen(generation, result)
                });
            }
            Message::Chosen(epoch, result) if epoch == generation => {
                self.busy = false;
                match result {
                    Ok(Some((path, preview))) => {
                        self.path = Some(path);
                        self.preview = Some(preview);
                    }
                    Ok(None) => {}
                    Err(error) => self.error = Some(error),
                }
            }
            Message::Import if !self.busy => {
                if let (Some(path), Some(target), Some(_)) =
                    (self.path.clone(), self.target(), self.preview.as_ref())
                {
                    self.busy = true;
                    self.error = None;
                    let format = exchange_format(self.format);
                    let (operation, cancel) = SessionOperation::new(
                        std::time::Instant::now() + std::time::Duration::from_secs(120),
                    );
                    self.cancellation = Some(cancel);
                    return cosmic::task::future(async move {
                        Message::Imported(
                            generation,
                            off_thread(move || {
                                facade
                                    .passkey_import_file(path, format, target, operation)
                                    .map_err(|e| e.to_string())
                            })
                            .await,
                        )
                    });
                }
            }
            Message::Imported(epoch, result) if epoch == generation => {
                self.busy = false;
                self.cancellation = None;
                match result {
                    Ok(report) => {
                        self.report = Some(report);
                        self.preview = None;
                        self.path = None;
                    }
                    Err(error) => self.error = Some(error),
                }
            }
            _ => {}
        }
        Task::none()
    }
}

fn exchange_format(index: usize) -> PasskeyExchangeFormat {
    match index {
        0 => PasskeyExchangeFormat::Cxf,
        1 => PasskeyExchangeFormat::Bitwarden,
        2 => PasskeyExchangeFormat::KeepassXcPasskey,
        _ => PasskeyExchangeFormat::KeepassXml,
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.cancel();
    }
}
