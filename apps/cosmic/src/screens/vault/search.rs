//! Native search debounce, pagination and correlated list completions.
use super::*;

impl State {
    pub(super) fn update_search(&mut self, message: Message, session: &Session) -> Outcome {
        if self.trash.active()
            && matches!(
                message,
                Message::ClearFilters
                    | Message::ClearQuery
                    | Message::LoadMore
                    | Message::ListScrolled { .. }
            )
        {
            return Outcome::None;
        }
        match message {
            Message::DateFilter(action) => {
                if !self.can_focus_search() {
                    return Outcome::None;
                }
                let previous = self.dates.range();
                if let Err(error) = self.dates.update(action) {
                    self.list_error = Some(error.to_string());
                    return Outcome::None;
                }
                if previous != self.dates.range() {
                    self.reconcile_selection();
                    return Outcome::Task(self.request_search(Duration::ZERO));
                }
            }
            Message::ClearFilters => {
                self.dates = Default::default();
                self.query.clear();
                self.results.cursor = None;
                self.results.reopen = None;
                self.results.pending_open = false;
                self.saved_outside = None;
                self.reconcile_selection();
                return Outcome::Task(self.request_search(Duration::ZERO));
            }
            Message::QueryInput(value) => {
                if !self.can_focus_search() {
                    return Outcome::None;
                }
                self.results.focused = true;
                return self.schedule_search(value);
            }

            Message::SearchFocus(focused) => {
                self.results.focused = focused;
                if !focused {
                    self.results.cursor = None;
                    self.results.pending_open = false;
                }
            }
            Message::MoveResult(down)
                if self.results.focused && self.can_focus_search() && !self.searching =>
            {
                let rows = self.visible();
                if !rows.is_empty() {
                    let current = self
                        .results
                        .cursor
                        .or_else(|| {
                            rows.iter()
                                .position(|row| Some(row.id.as_str()) == self.selected_item_id())
                        })
                        .unwrap_or(0);
                    let index = if down {
                        (current + 1).min(rows.len() - 1)
                    } else {
                        current.saturating_sub(1)
                    };
                    self.clear_selection();
                    self.results.cursor = Some(index);
                    return Outcome::Task(self.results.scroll_to(index));
                }
            }
            Message::OpenResult if self.can_focus_search() => {
                if self.searching {
                    self.results.pending_open = true;
                    return Outcome::None;
                }
                let target = self
                    .visible_rows()
                    .nth(self.results.cursor.unwrap_or(0))
                    .map(|row| (row.summary.id.clone(), row.button_id.clone()));
                if let Some((id, button)) = target {
                    self.results.focused = false;
                    self.results.cursor = None;
                    self.saved_outside = None;
                    // Return transfers focus out of the input. Otherwise Alt+digits
                    // can be inserted into the query before the copy command runs.
                    return Outcome::Task(Task::batch([
                        self.load_detail(id, session),
                        widget::button::focus(button),
                    ]));
                }
            }
            Message::ToggleFilters if self.can_focus_search() => {
                self.results.filters_open = !self.results.filters_open;
            }
            Message::ChooseFolder(index) if self.can_focus_search() => {
                if let Some(filter) = self.results.folders.get(index) {
                    self.results.folder = filter.clone();
                    self.batch = Default::default();
                    self.results.filters_open = false;
                    self.results.cursor = None;
                    self.saved_outside = None;
                    self.reconcile_selection();
                    if self.category_needs_prefetch() {
                        return self.load_more(session);
                    }
                }
            }
            Message::AllMatches | Message::ShowSaved if self.can_focus_search() => {
                self.results.folder = FolderFilter::Any;
                self.batch = Default::default();
                self.results.cursor = None;
                self.nav.activate_position(0);
                self.reconcile_selection();
                if let Some((id, title)) = self
                    .saved_outside
                    .take()
                    .filter(|_| matches!(message, Message::ShowSaved))
                {
                    if self.visible().iter().any(|row| row.id == id) {
                        return self.update(Message::Select(id), session);
                    }
                    let outcome = self.schedule_search(title);
                    self.results.reopen = Some(id);
                    return outcome;
                }
                if self.category_needs_prefetch() {
                    return self.load_more(session);
                }
            }
            Message::MoveResult(_)
            | Message::OpenResult
            | Message::ToggleFilters
            | Message::ChooseFolder(_)
            | Message::AllMatches
            | Message::ShowSaved => {}
            Message::ClearQuery => return self.schedule_search(String::new()),

            Message::Escape => {
                if self.sync.showing_details {
                    self.sync.showing_details = false;
                    return Outcome::None;
                }
                if self.editor.is_some() {
                    return self.update(Message::Editor(editor::Message::Cancel), session);
                }
                if self.history.is_some() {
                    return self.update(Message::History(history::Message::Close), session);
                }
                if !self.can_focus_search() {
                    return Outcome::None;
                }
                if self.results.filters_open {
                    self.results.filters_open = false;
                    return Outcome::None;
                }
                let search = self.schedule_search(String::new());
                self.results.focused = true;
                let focus = widget::text_input::focus(self.search_id.clone());
                return match search {
                    Outcome::Task(task) => Outcome::Task(Task::batch([task, focus])),
                    _ => Outcome::Task(focus),
                };
            }

            Message::ListScrolled {
                remaining,
                viewport_height,
            } => {
                if remaining <= viewport_height * PREFETCH_VIEWPORTS {
                    return self.load_more(session);
                }
            }

            Message::SearchReady(generation) => {
                if generation != self.list_generation {
                    return Outcome::None;
                }
                let query = self.query.trim().to_string();
                let dates = self.dates.range();
                let backend_query = (!query.is_empty()).then(|| query.clone());
                let facade = session.facade();
                return Outcome::Task(cosmic::task::future(async move {
                    Message::SearchLoaded {
                        generation,
                        query,
                        result: off_thread(move || {
                            local::items_page(
                                &facade,
                                None,
                                backend_query,
                                dates,
                                local::PAGE_LIMIT,
                            )
                        })
                        .await,
                    }
                }));
            }

            Message::SearchLoaded {
                generation,
                query,
                result,
            } => {
                if generation != self.list_generation {
                    return Outcome::None;
                }
                self.searching = false;
                match result {
                    Ok(page) => {
                        self.applied_query = query;
                        self.applied_dates = self.dates.range();
                        self.apply_page(page, true);
                        self.rebuild_nav();
                        self.reconcile_selection();
                        if std::mem::take(&mut self.results.pending_open)
                            && self.results.focused
                            && !self.visible().is_empty()
                        {
                            return self.update(Message::OpenResult, session);
                        }
                        if let Some(id) = self.results.reopen.take() {
                            return self.update(Message::Select(id), session);
                        }
                        if self.category_needs_prefetch() {
                            return self.load_more(session);
                        }
                    }
                    Err(err) => self.list_error = Some(err),
                }
            }

            Message::LoadMore => {
                return self.load_more(session);
            }

            Message::MoreLoaded { generation, result } => {
                if generation != self.list_generation {
                    return Outcome::None;
                }
                self.busy = false;
                match result {
                    Ok(page) => {
                        self.apply_page(page, false);
                        self.rebuild_nav();
                        self.reconcile_selection();
                        if self.category_needs_prefetch() {
                            return self.load_more(session);
                        }
                    }
                    Err(err) => self.list_error = Some(err),
                }
            }

            _ => unreachable!("only search messages reach this handler"),
        }
        Outcome::None
    }

    fn schedule_search(&mut self, value: String) -> Outcome {
        if self.switching_context
            || self.editor.is_some()
            || self.history.is_some()
            || value == self.query
        {
            return Outcome::None;
        }
        self.results.cursor = None;
        self.results.reopen = None;
        self.results.pending_open = false;
        self.saved_outside = None;
        self.query = value;
        self.clear_selection();
        let delay = if self.query.trim().is_empty() {
            Duration::ZERO
        } else {
            SEARCH_DEBOUNCE
        };
        Outcome::Task(self.request_search(delay))
    }

    pub(super) fn request_search(&mut self, delay: Duration) -> Task<Message> {
        self.batch = Default::default();
        self.busy = false; // Superseded pagination no longer owns the list.
        self.list_generation = self.list_generation.wrapping_add(1);
        let generation = self.list_generation;
        self.searching = true;
        self.list_error = None;
        cosmic::task::future(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Message::SearchReady(generation)
        })
    }

    pub(super) fn can_load_more(&self) -> bool {
        self.next_cursor.is_some()
            && self.applied_dates == self.dates.range()
            && !self.busy
            && !self.searching
            && self.editor.is_none()
            && self.history.is_none()
            && self.items.len() < ITEM_CACHE_LIMIT
    }

    fn load_more(&mut self, session: &Session) -> Outcome {
        if !self.can_load_more() {
            return Outcome::None;
        }
        let Some(cursor) = self.next_cursor.clone() else {
            return Outcome::None;
        };
        let facade = session.facade();
        let generation = self.list_generation;
        let query = (!self.applied_query.is_empty()).then(|| self.applied_query.clone());
        let dates = self.applied_dates;
        self.busy = true;
        Outcome::Task(cosmic::task::future(async move {
            Message::MoreLoaded {
                generation,
                result: off_thread(move || {
                    local::items_page(&facade, Some(cursor), query, dates, local::PAGE_LIMIT)
                })
                .await,
            }
        }))
    }
}

#[derive(Default)]
pub(super) struct Results {
    pub focused: bool,
    pub pending_open: bool,
    pub cursor: Option<usize>,
    pub filters_open: bool,
    pub folders: Vec<FolderFilter>,
    pub folder: FolderFilter,
    reopen: Option<String>,
}

impl Results {
    pub fn rebuild_folders(&mut self, items: &[ItemSummaryView]) {
        let tree = zann_ui_core::build_folder_tree(items);
        self.folders = vec![FolderFilter::Any, FolderFilter::WithoutFolder];
        self.folders
            .extend(tree.flat_paths().into_iter().map(FolderFilter::Path));
        if !self.folders.contains(&self.folder) {
            self.folders.push(self.folder.clone());
        }
    }

    fn scroll_to(&self, index: usize) -> Task<Message> {
        use cosmic::iced::widget::scrollable::{scroll_to, AbsoluteOffset};
        scroll_to(
            "vault-results".into(),
            AbsoluteOffset {
                x: None,
                y: Some(index.saturating_sub(2) as f32 * super::view::ROW_HEIGHT),
            },
        )
    }
}
