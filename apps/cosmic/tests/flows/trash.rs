//! Exercise real UI effects on throwaway SQLite vaults only.
use super::*;
use cosmic::iced::{
    futures::StreamExt,
    keyboard::Modifiers,
    runtime::{task::into_stream, Action},
};
use vault::{Message::*, Outcome, State, TrashKind};

fn finish(outcome: Outcome) -> vault::Message {
    let Outcome::Task(task) = outcome else {
        panic!("expected background operation")
    };
    let mut stream = into_stream(task).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            while let Some(action) = stream.next().await {
                if let Action::Output(msg) = action {
                    return msg;
                }
            }
            panic!("missing completion")
        })
}
fn state(session: &Session, trash: bool) -> State {
    let page = local::items(&session.facade(), None, None).unwrap();
    let mut state = State::new(page, None);
    load_vault_context(&mut state, session);
    if trash {
        list_states::activate(&mut state, "trash");
    }
    state
}
fn write(outcome: Outcome) {
    let TrashDone(_, result) = finish(outcome) else {
        panic!("write completion")
    };
    result.unwrap();
}

#[test]
fn range_toggle_restore_and_permanent_confirmation() {
    let (_dir, s) = vault_with_items();
    let mut v = state(&s, false);
    let ids: Vec<_> = v.visible().iter().map(|i| i.id.clone()).collect();
    v.update(Select(ids[0].clone()), &s);
    v.update(Modifiers(Modifiers::SHIFT), &s);
    v.update(Select(ids[1].clone()), &s);
    assert_eq!(v.selection_count(), 2);
    v.update(Modifiers(Modifiers::CTRL), &s);
    v.update(Select(ids[0].clone()), &s);
    assert_eq!(v.selected_item_id(), Some(ids[1].as_str()));
    v.update(Select(ids[0].clone()), &s);
    v.reset_input();
    assert_eq!(v.selection_count(), 2);
    v.update(Trash(TrashKind::Move, None), &s);
    assert!(!v.can_focus_search());
    let _ = v.view();
    v.update(Escape, &s);
    assert_eq!(state(&s, false).visible().len(), 2);
    v.update(Trash(TrashKind::Move, None), &s);
    write(v.update(ConfirmTrash, &s));
    let mut deleted = state(&s, true);
    assert_eq!(deleted.visible().len(), 2);
    deleted.update(SelectAll, &s);
    write(deleted.update(Trash(TrashKind::Restore, None), &s));
    let mut normal = state(&s, false);
    assert_eq!(normal.visible().len(), 2);
    normal.update(SelectAll, &s);
    normal.update(Trash(TrashKind::Move, None), &s);
    write(normal.update(ConfirmTrash, &s));
    let mut deleted = state(&s, true);
    deleted.update(Select(ids[0].clone()), &s);
    deleted.update(Trash(TrashKind::Purge, None), &s);
    deleted.update(CancelTrash, &s);
    assert_eq!(state(&s, true).visible().len(), 2);
    deleted.update(Trash(TrashKind::Purge, None), &s);
    write(deleted.update(ConfirmTrash, &s));
    let mut remaining = state(&s, true);
    assert_eq!(remaining.visible().len(), 1);
    let ready = finish(remaining.update(Trash(TrashKind::Empty, None), &s));
    remaining.update(ready, &s);
    write(remaining.update(ConfirmTrash, &s));
    assert!(state(&s, true).visible().is_empty());
}

#[test]
fn select_all_respects_pages_filters_and_cancellation() {
    let (_dir, s) = vault_with_items();
    let page = local::items_page(&s.facade(), None, None, None, 1).unwrap();
    assert!(page.next_cursor.is_some());
    let mut v = State::new(page, None);
    load_vault_context(&mut v, &s);
    let pending = v.update(SelectAll, &s);
    v.update(Escape, &s);
    v.update(finish(pending), &s);
    assert_eq!(v.selection_count(), 0);
    let ready = finish(v.update(SelectAll, &s));
    v.update(ready, &s);
    assert_eq!(v.selection_count(), 2);
    assert_eq!(v.visible().len(), 1);
    list_states::activate(&mut v, "login");
    assert_eq!(v.selection_count(), 0);
    let ready = finish(v.update(SelectAll, &s));
    v.update(ready, &s);
    assert_eq!(v.selection_count(), 1);
}

#[test]
fn stale_selection_aborts_the_entire_move() {
    let (_dir, s) = vault_with_items();
    let mut v = state(&s, false);
    v.update(SelectAll, &s);
    v.update(Trash(TrashKind::Move, None), &s);
    let id = v
        .visible()
        .iter()
        .find(|i| i.type_id == "login")
        .unwrap()
        .id
        .clone();
    s.facade()
        .item_update(
            id,
            ItemUpdate {
                title: "changed".into(),
                path: "personal/changed".into(),
                type_id: "login".into(),
                payload_json: LOGIN_PAYLOAD.into(),
            },
        )
        .unwrap();
    assert!(matches!(
        finish(v.update(ConfirmTrash, &s)),
        TrashDone(_, Err(_))
    ));
    assert_eq!(state(&s, false).visible().len(), 2);
    assert!(state(&s, true).visible().is_empty());
}
