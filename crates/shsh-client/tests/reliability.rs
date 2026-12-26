//! Two devices with a real server and connections that end at the worst moment.

mod common;
#[path = "common/device.rs"]
mod device;

use common::{TestServer, now_ms};
use device::{Cut, Device, PATIENCE};
use shsh_core::{engine::Notice, profile::Delivery};
use tokio::time::Instant;

const WEEK_MS: u64 = 7 * 24 * 60 * 60 * 1000;

async fn run_until(
    ana: &mut Device,
    beto: &mut Device,
    mut done: impl FnMut(&mut Device, &mut Device) -> bool,
) {
    let start = Instant::now();
    while !done(ana, beto) {
        assert!(start.elapsed() < PATIENCE, "it never happened");
        ana.step().await;
        beto.step().await;
    }
}

async fn ana_and_beto(server: &TestServer) -> (Device, Device) {
    let (mut ana, mut beto) = (Device::new("ana", server), Device::new("beto", server));
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    run_until(&mut ana, &mut beto, |ana, beto| {
        ana.engine().is_online() && !beto.engine().profile().needs_fallback_key().unwrap()
    })
    .await;
    ana.engine().add_contact(&beto_name, now_ms()).unwrap();
    run_until(&mut ana, &mut beto, |_, beto| {
        beto.engine().profile().contact(&ana_name).is_ok()
    })
    .await;
    beto.engine().accept_contact(&ana_name, now_ms()).unwrap();
    run_until(&mut ana, &mut beto, |ana, _| ana.has_accepted(&beto_name)).await;
    (ana, beto)
}

/// Ana's connections end after 0 frames, after 1, after 2, and so on until the whole
/// conversation fits. That covers every stage of signing in, sending and receiving.
async fn messages_arrive_once_with(cut: Cut) {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server).await;
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    let (mut from_ana, mut from_beto) = (Vec::new(), Vec::new());

    for frames in 0.. {
        ana.disconnect();
        for part in ["x", "y"] {
            from_ana.push(format!("a{frames}{part}"));
            ana.write(&beto_name, from_ana.last().unwrap());
            from_beto.push(format!("b{frames}{part}"));
            beto.write(&ana_name, from_beto.last().unwrap());
        }
        ana.cut = Some((frames, cut));
        run_until(&mut ana, &mut beto, |ana, beto| {
            ana.all_delivered(&beto_name) && beto.all_delivered(&ana_name)
        })
        .await;

        assert_eq!(beto.texts(&ana_name, false), from_ana);
        assert_eq!(ana.texts(&beto_name, false), from_beto);
        assert_eq!(ana.texts(&beto_name, true), from_ana);
        if ana.cut.take().is_some() {
            println!("{cut:?}: {frames} stages");
            // Greetings, access, four messages, their answers and the receipts.
            assert!(frames > 15);
            break;
        }
    }
    let trouble = |notice: &Notice| matches!(notice, Notice::Unreadable(_));
    assert!(!ana.notices.iter().chain(&beto.notices).any(trouble));
}

#[tokio::test]
async fn messages_arrive_once_after_losing_the_connections_at_every_stage() {
    messages_arrive_once_with(Cut::Connections).await;
}

#[tokio::test]
async fn messages_arrive_once_after_the_program_ends_at_every_stage() {
    messages_arrive_once_with(Cut::Program).await;
}

#[tokio::test]
async fn a_damaged_message_is_reported_and_the_chat_goes_on() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server).await;
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    ana.write(&beto_name, "uno");
    beto.write(&ana_name, "dos");
    run_until(&mut ana, &mut beto, |ana, beto| {
        ana.all_delivered(&beto_name) && beto.all_delivered(&ana_name)
    })
    .await;

    ana.damage_next = true;
    ana.write(&beto_name, "dañado");
    // The new session is ready once it is no longer due.
    run_until(&mut ana, &mut beto, |_, beto| {
        let unreadable = Notice::Unreadable(ana_name.clone());
        let now = beto.now();
        let profile = beto.engine().profile();
        let due = profile.should_reset_session(&ana_name, now).unwrap();
        beto.notices.contains(&unreadable) && !due
    })
    .await;
    beto.write(&ana_name, "tres");
    ana.write(&beto_name, "cuatro");
    run_until(&mut ana, &mut beto, |ana, beto| {
        beto.all_delivered(&ana_name)
            && beto.texts(&ana_name, false).len() == 2
            && ana.texts(&beto_name, false).len() == 2
    })
    .await;
    assert_eq!(beto.texts(&ana_name, false), ["uno", "cuatro"]);
    assert_eq!(
        beto.notices
            .iter()
            .filter(|n| matches!(n, Notice::Unreadable(_)))
            .count(),
        1
    );

    // The one that was lost never looks delivered.
    let messages = ana.engine().profile().messages(&beto_name).unwrap();
    let damaged = messages.iter().find(|m| m.text.as_str() == "dañado");
    let delivery = damaged.unwrap().delivery;
    assert!(matches!(delivery, Some(Delivery::Sent { .. })));
}

#[tokio::test]
async fn the_fallback_key_changes_every_week() {
    let server = TestServer::start().await;
    let (mut ana, mut beto) = ana_and_beto(&server).await;
    let (ana_name, beto_name) = (ana.name.clone(), beto.name.clone());
    beto.ahead_ms = WEEK_MS + 1;
    let now = beto.now();
    assert!(beto.engine().profile().is_fallback_key_old(now).unwrap());
    beto.engine().tick(now).unwrap();
    run_until(&mut ana, &mut beto, |_, beto| {
        let now = beto.now();
        let profile = beto.engine().profile();
        !profile.is_fallback_key_old(now).unwrap() && !profile.needs_fallback_key().unwrap()
    })
    .await;
    ana.write(&beto_name, "hola");
    run_until(&mut ana, &mut beto, |_, beto| {
        beto.texts(&ana_name, false) == ["hola"]
    })
    .await;
}
