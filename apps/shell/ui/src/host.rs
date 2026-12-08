use crate::{
    message,
    native::{self, NativeBackend},
    t,
};
use leptos::{leptos_dom::helpers::set_interval_with_handle, prelude::*, task::spawn_local};
use nestlink_ui_model::{HostAction, HostNotice, Problem};
use nestlink_web_ui::{HostRequestCard, HostSessionBar};
use std::{cell::Cell, rc::Rc, time::Duration};

#[component]
pub(super) fn HostWindow(session: bool) -> impl IntoView {
    let notice = RwSignal::new(None::<HostNotice>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(None::<Problem>);
    let clock = RwSignal::new(native::now() as u64);
    if let Ok(timer) = set_interval_with_handle(
        move || clock.set(native::now() as u64),
        Duration::from_millis(250),
    ) {
        on_cleanup(move || timer.clear());
    }
    let sequence = Rc::new(Cell::new(0u64));
    let refresh = UnsyncCallback::new(move |()| {
        let version = sequence.get().wrapping_add(1);
        sequence.set(version);
        let sequence = sequence.clone();
        spawn_local(async move {
            let result = NativeBackend::host_notice().await;
            if sequence.get() != version {
                return;
            }
            match result {
                Ok(value) => {
                    if notice.with_untracked(|old| old.as_ref().map(ticket))
                        != value.as_ref().map(ticket)
                    {
                        error.set(None);
                    }
                    notice.set(value);
                }
                Err(problem) => error.set(Some(problem)),
            }
        });
    });
    spawn_local(async move {
        let _ = NativeBackend::observe_host(move |_| refresh.run(())).await;
        refresh.run(());
    });
    let submit = Callback::new(move |action: HostAction| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            if let Err(problem) = NativeBackend::host_action(action).await {
                error.set(Some(problem));
            }
            busy.set(false);
            refresh.run(());
        });
    });
    let drag = Callback::new(move |()| spawn_local(NativeBackend::host_drag()));
    let busy = Signal::derive(move || busy.get());
    let clock = Signal::derive(move || clock.get());
    view! {
        <div class="host-window" class:host-session-window=session>
            <main class="host-notice-root">
                <For each={move || notice.get().into_iter().collect::<Vec<_>>()} key=ticket
                    children={move |entry| match entry {
                        HostNotice::Request(initial) => {
                            let current = initial.ticket;
                            let fallback = StoredValue::new(initial);
                            let view = Signal::derive(move || {
                                let mut request = notice.with(|value| match value {
                                    Some(HostNotice::Request(request)) if request.ticket == current => request.clone(),
                                    _ => fallback.with_value(Clone::clone),
                                });
                                request.problem = error.get().or(request.problem);
                                request
                            });
                            view! { <HostRequestCard view clock busy submit translate=t message /> }.into_any()
                        }
                        HostNotice::Session(initial) => {
                            let current = initial.ticket;
                            let fallback = StoredValue::new(initial);
                            let view = Signal::derive(move || {
                                let mut session = notice.with(|value| match value {
                                    Some(HostNotice::Session(session)) if session.ticket == current => session.clone(),
                                    _ => fallback.with_value(Clone::clone),
                                });
                                session.problem = error.get().or(session.problem);
                                session
                            });
                            view! { <HostSessionBar view clock busy submit drag translate=t message /> }.into_any()
                        }
                    }} />
            </main>
        </div>
    }
}

fn ticket(notice: &HostNotice) -> u32 {
    match notice {
        HostNotice::Request(view) => view.ticket,
        HostNotice::Session(view) => view.ticket,
    }
}
