//! Native editor/history effects and correlated completion routing.
use super::*;

impl State {
    pub(super) fn refresh_history(&self, session: &Session) -> Task<Message> {
        let Some(history) = self
            .history
            .as_ref()
            .filter(|history| !history.is_loading() && !history.is_restoring())
        else {
            return Task::none();
        };
        let item_id = history.item_id().to_string();
        let generation = self.editing_generation;
        let facade = session.facade();
        cosmic::task::future(async move {
            Message::HistoryResponse(
                generation,
                history::Message::EntriesRefreshed(
                    off_thread(move || local::item_history(&facade, item_id)).await,
                ),
            )
        })
    }

    pub(super) fn update_editing(&mut self, message: Message, session: &Session) -> Outcome {
        match &message {
            Message::Saved(id, _) if *id != self.editing_generation || self.editor.is_none() => {
                return Outcome::None
            }
            Message::RefreshedAfterSave(id, list, _, _)
                if *id != self.editing_generation || *list != self.list_generation =>
            {
                return Outcome::None
            }
            _ => {}
        }
        let generation = self.editing_generation;
        match message {
            Message::OpenCreate | Message::CreateType(_) => {
                if !self.can_create() {
                    return Outcome::None;
                }
                let kind = match message {
                    Message::CreateType(kind) => kind,
                    _ => self.preferred_create_type().to_owned(),
                };
                let folders: Vec<String> = self
                    .results
                    .folders
                    .iter()
                    .filter_map(|folder| match folder {
                        FolderFilter::Path(path) => Some(path.clone()),
                        _ => None,
                    })
                    .collect();
                match editor::State::create(kind) {
                    Ok(editor) => {
                        let editor = editor.with_folders(folders);
                        self.clear_selection();
                        self.saved_outside = None;
                        self.results.cursor = None;
                        self.results.focused = false;
                        let focus = editor.focus_name().map(Message::Editor);
                        self.editor = Some(editor);
                        self.editing_generation = crate::backend::next_view_request();
                        return Outcome::Task(focus);
                    }
                    Err(error) => self.error = Some(error),
                }
            }

            Message::OpenEdit => {
                if !self.can_edit() {
                    return Outcome::None;
                }
                let folders: Vec<String> = self
                    .results
                    .folders
                    .iter()
                    .filter_map(|folder| match folder {
                        FolderFilter::Path(path) => Some(path.clone()),
                        _ => None,
                    })
                    .collect();
                if let Some(detail) = self.detail.as_ref() {
                    match editor::State::edit(detail) {
                        Ok(editor) => {
                            let editor = editor.with_folders(folders);
                            self.results.focused = false;
                            self.reset_detail_interactions();
                            self.editor = Some(editor);
                            self.editing_generation = crate::backend::next_view_request();
                        }
                        Err(error) => self.error = Some(error),
                    }
                }
            }

            Message::OpenHistory => {
                if !self.can_edit() {
                    return Outcome::None;
                }
                let Some(detail) = self.detail.as_ref() else {
                    return Outcome::None;
                };
                let state = history::State::new(detail);
                self.reset_detail_interactions();
                let item_id = state.item_id().to_string();
                self.editing_generation = crate::backend::next_view_request();
                let generation = self.editing_generation;
                self.history = Some(state);
                let facade = session.facade();
                return Outcome::Task(cosmic::task::future(async move {
                    Message::HistoryResponse(
                        generation,
                        history::Message::EntriesLoaded(
                            off_thread(move || local::item_history(&facade, item_id)).await,
                        ),
                    )
                }));
            }

            Message::Editor(message) => {
                let reveal_toggled = matches!(&message, editor::Message::ToggleReveal(_));
                let Some(editor) = self.editor.as_mut() else {
                    return Outcome::None;
                };
                match editor.update(message) {
                    editor::Outcome::None => {
                        if reveal_toggled && self.reveal_seconds > 0 {
                            self.reveal_generation = self.reveal_generation.wrapping_add(1);
                            let generation = self.reveal_generation;
                            let seconds = u64::from(self.reveal_seconds);
                            return Outcome::Task(cosmic::task::future(async move {
                                tokio::time::sleep(Duration::from_secs(seconds)).await;
                                Message::HideRevealed(generation)
                            }));
                        }
                    }
                    editor::Outcome::IconTask(task) => {
                        return Outcome::Task(task.map(Message::Editor))
                    }
                    editor::Outcome::Cancel => self.editor = None,
                    editor::Outcome::Submit(request) => {
                        let facade = session.facade();
                        return Outcome::Task(cosmic::task::future(async move {
                            let saved = off_thread(move || match request {
                                SaveRequest::Create(item) => local::item_create(&facade, item),
                                SaveRequest::Update { id, item } => {
                                    local::item_update(&facade, id, item)
                                }
                            })
                            .await
                            .and_then(Detail::parse);
                            Message::Saved(generation, saved)
                        }));
                    }
                }
            }

            Message::HistoryResponse(generation, message) => {
                if generation == self.editing_generation && self.history.is_some() {
                    return self.update(Message::History(message), session);
                }
            }

            Message::History(message) => {
                let Some(history) = self.history.as_mut() else {
                    return Outcome::None;
                };
                let generation = self.editing_generation;
                let reveal_toggled = matches!(
                    &message,
                    history::Message::Detail(detail::Message::ToggleReveal(_))
                );
                match history.update(message) {
                    history::Outcome::None => {
                        if reveal_toggled && self.reveal_seconds > 0 {
                            self.reveal_generation = self.reveal_generation.wrapping_add(1);
                            let generation = self.reveal_generation;
                            let seconds = u64::from(self.reveal_seconds);
                            return Outcome::Task(cosmic::task::future(async move {
                                tokio::time::sleep(Duration::from_secs(seconds)).await;
                                Message::HideRevealed(generation)
                            }));
                        }
                    }
                    history::Outcome::LoadVersion {
                        entry_id,
                        version,
                        request,
                    } => {
                        let item_id = history.item_id().to_string();
                        let facade = session.facade();
                        return Outcome::Task(cosmic::task::future(async move {
                            Message::HistoryResponse(
                                generation,
                                history::Message::VersionLoaded {
                                    version,
                                    request,
                                    result: off_thread(move || {
                                        local::item_history_get(&facade, item_id, entry_id)
                                    })
                                    .await,
                                },
                            )
                        }));
                    }
                    history::Outcome::Restore { entry_id, checksum } => {
                        let item_id = history.item_id().to_string();
                        let facade = session.facade();
                        return Outcome::Task(cosmic::task::future(async move {
                            Message::HistoryResponse(
                                generation,
                                history::Message::Restored(
                                    off_thread(move || {
                                        local::item_history_restore(
                                            &facade, item_id, entry_id, checksum,
                                        )
                                    })
                                    .await
                                    .and_then(Detail::parse),
                                ),
                            )
                        }));
                    }
                    history::Outcome::Restored(detail) => {
                        self.history = None;
                        return self.after_save(detail, session);
                    }
                    history::Outcome::Copy(value) => {
                        return Outcome::Copy {
                            value,
                            feedback: Task::none(),
                        };
                    }
                    history::Outcome::Close => self.history = None,
                }
            }

            Message::Saved(_, Ok(detail)) => {
                self.editor = None;
                return self.after_save(detail, session);
            }

            Message::Saved(_, Err(err)) => {
                if let Some(editor) = self.editor.as_mut() {
                    editor.set_error(err);
                }
            }

            Message::RefreshedAfterSave(_, _, request, Ok(page)) => {
                self.apply_page(page, true);
                self.rebuild_nav();
                if self.selection.request != request {
                    self.reconcile_selection();
                } else if let Some(detail) = self
                    .detail
                    .as_ref()
                    .filter(|card| !self.visible().iter().any(|item| item.id == card.id))
                {
                    self.saved_outside = Some((detail.id.clone(), detail.title.clone()));
                    self.clear_selection();
                }
                if self.category_needs_prefetch() {
                    return self.update(Message::LoadMore, session);
                }
            }

            Message::RefreshedAfterSave(_, _, _, Err(err)) => {
                // The write already succeeded, so keep the new detail visible
                // and report only the failed list refresh.
                self.error = Some(err);
            }

            _ => unreachable!("only editing messages reach this handler"),
        }
        Outcome::None
    }

    fn after_save(&mut self, detail: Detail, session: &Session) -> Outcome {
        self.install_detail(detail);
        self.selection.just_saved = true;
        let request = self.selection.request;
        let feedback = cosmic::task::future(async move {
            tokio::time::sleep(FEEDBACK_DURATION).await;
            Message::ClearSaved(request)
        });
        self.list_generation = self.list_generation.wrapping_add(1);
        self.searching = false;
        self.error = None;
        let generation = self.editing_generation;
        let list_generation = self.list_generation;
        let facade = session.facade();
        let query = (!self.applied_query.is_empty()).then(|| self.applied_query.clone());
        let updated = self.applied_dates;
        let keeping = self.items.len() as u32;
        let refresh = cosmic::task::future(async move {
            Message::RefreshedAfterSave(
                generation,
                list_generation,
                request,
                off_thread(move || local::refresh_items(&facade, query, updated, keeping)).await,
            )
        });
        Outcome::Task(Task::batch([
            refresh,
            feedback,
            self.load_vaults(session),
            self.local_change(session),
        ]))
    }
}
