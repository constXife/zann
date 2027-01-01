use super::*;
use cosmic::iced::futures::StreamExt;
use cosmic::iced::runtime::{task::into_stream, Action};

fn read_completion(outcome: vault::Outcome) -> vault::Message {
    let vault::Outcome::Task(task) = outcome else {
        panic!("card read task")
    };
    let mut stream = into_stream(task).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            while let Some(action) = stream.next().await {
                if let Action::Output(message @ vault::Message::Loaded { .. }) = action {
                    return message;
                }
            }
            panic!("card read completion")
        })
}

#[test]
fn replacement_cancels_the_real_core_read_and_current_read_projects_typed_fields() {
    let (_dir, session) = vault_with_items();
    let page = local::items(&session.facade(), None, None).unwrap();
    let old_id = page
        .items
        .iter()
        .find(|item| item.type_id != "login")
        .unwrap()
        .id
        .clone();
    let current_id = page
        .items
        .iter()
        .find(|item| item.type_id == "login")
        .unwrap()
        .id
        .clone();
    let mut state = vault::State::new(page, None);
    load_vault_context(&mut state, &session);
    let old = state.update(vault::Message::Select(old_id), &session);
    let current = state.update(vault::Message::Select(current_id.clone()), &session);
    let cancelled = read_completion(old);
    assert!(
        matches!(&cancelled, vault::Message::Loaded { result: Err(error), .. } if error.contains("cancelled"))
    );
    state.update(cancelled, &session);
    assert_eq!(state.selected_item_id(), Some(current_id.as_str()));
    state.update(read_completion(current), &session);
    assert!(state.detail_ready());
    let detail = state.detail().unwrap();
    assert_eq!(detail.id, current_id);
    assert_eq!(
        detail
            .fields
            .iter()
            .map(|field| field.key.as_str())
            .collect::<Vec<_>>(),
        ["username", "password", "otp"]
    );
    assert!(
        detail
            .fields
            .iter()
            .find(|field| field.key == "password")
            .unwrap()
            .masked
    );
    assert!(detail.has_totp());
    // The retained payload still opens the canonical edit draft without
    // grabbing focus on the title field.
    let before_edit = state.editing_request_id();
    assert!(matches!(
        state.update(vault::Message::OpenEdit, &session),
        vault::Outcome::None
    ));
    assert_ne!(state.editing_request_id(), before_edit);
    assert!(!state.can_edit());
    let _ = state.view();
}

#[test]
fn dropping_the_screen_cancels_a_worker_already_captured_by_its_task() {
    let (_dir, session) = vault_with_items();
    let page = local::items(&session.facade(), None, None).unwrap();
    let id = page.items[0].id.clone();
    let mut state = vault::State::new(page, None);
    load_vault_context(&mut state, &session);
    let pending = state.update(vault::Message::Select(id), &session);
    drop(state);
    assert!(
        matches!(read_completion(pending), vault::Message::Loaded { result: Err(error), .. } if error.contains("cancelled"))
    );
}

#[test]
fn search_focus_moves_to_the_confirmed_result_before_copying() {
    use vault::Message::*;
    use zann_cosmic::screens::detail::CopyTarget::*;
    let (_dir, session) = vault_with_items();
    let mut state = vault::State::new(local::items(&session.facade(), None, None).unwrap(), None);
    load_vault_context(&mut state, &session);
    let second = state.visible()[1].id.clone();
    state.update(FocusSearch, &session);
    state.update(MoveResult(true), &session);
    assert!(!state.can_copy_field(Password));
    let read = state.update(OpenResult, &session);
    assert_eq!(state.selected_item_id(), Some(second.as_str()));
    assert!(matches!(
        state.update(CopyField(Password), &session),
        vault::Outcome::None
    ));
    state.update(read_completion(read), &session);
    assert!(state.detail_ready());

    state.update(FocusSearch, &session);
    state.update(QueryInput("mail".into()), &session);
    state.update(OpenResult, &session);
    let read = state.update(
        SearchLoaded {
            generation: 1,
            query: "mail".into(),
            result: local::items(&session.facade(), None, Some("mail".into())),
        },
        &session,
    );
    state.update(read_completion(read), &session);
    for target in [Username, Password, Code] {
        assert!(
            matches!(state.update(CopyField(target),&session),vault::Outcome::Copy{value,..} if !value.is_empty())
        );
    }
    assert!(state.detail().unwrap().fields.iter().all(|f| !f.revealed));
    state.update(OpenEdit, &session);
    assert!(!state.can_copy_field(Password));
    assert!(!state.can_save());
    state.update(
        Editor(zann_cosmic::screens::editor::Message::Name(
            "Updated".into(),
        )),
        &session,
    );
    assert!(state.can_save());
    assert!(matches!(
        state.update(CopyField(Code), &session),
        vault::Outcome::None
    ));
}

#[test]
fn saving_outside_filtered_results_offers_reopening_only_the_saved_id() {
    use vault::Message::*;
    let (_dir, session) = vault_with_items();
    let all = local::items(&session.facade(), None, None).unwrap();
    let mut state = vault::State::new(all.clone(), None);
    load_vault_context(&mut state, &session);
    state.update(QueryInput("mail".into()), &session);
    state.update(
        SearchLoaded {
            generation: 1,
            query: "mail".into(),
            result: local::items(&session.facade(), None, Some("mail".into())),
        },
        &session,
    );
    state.update(OpenCreate, &session);
    let generation = state.editing_request_id();
    let other = all
        .items
        .iter()
        .find(|item| item.type_id != "login")
        .unwrap();
    let detail =
        super::Detail::parse(local::item_get(&session.facade(), other.id.clone()).unwrap())
            .unwrap();
    state.update(Saved(generation, Ok(detail)), &session);
    state.update(
        RefreshedAfterSave(
            generation,
            2,
            state.detail_request_id(),
            local::items(&session.facade(), None, Some("mail".into())),
        ),
        &session,
    );
    assert!(state.detail().is_none());
    assert_eq!(state.visible().len(), 1);
    assert!(matches!(
        state.update(ShowSaved, &session),
        vault::Outcome::Task(_)
    ));
    let read = state.update(
        SearchLoaded {
            generation: 3,
            query: other.title.clone(),
            result: Ok(all.clone()),
        },
        &session,
    );
    state.update(read_completion(read), &session);
    assert_eq!(state.selected_item_id(), Some(other.id.as_str()));
}

#[test]
fn folder_filter_and_all_matches_preserve_the_applied_query() {
    use vault::Message::*;
    let (_dir, session) = vault_with_items();
    let mut state = vault::State::new(local::items(&session.facade(), None, None).unwrap(), None);
    load_vault_context(&mut state, &session);
    state.update(QueryInput("mail".into()), &session);
    state.update(
        SearchLoaded {
            generation: 1,
            query: "mail".into(),
            result: local::items(&session.facade(), None, Some("mail".into())),
        },
        &session,
    );
    state.update(ChooseFolder(1), &session);
    assert!(state.visible().is_empty());
    state.update(AllMatches, &session);
    assert_eq!(state.visible().len(), 1);
    assert_eq!(state.visible()[0].title, "mail");
}
