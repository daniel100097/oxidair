// SPDX-License-Identifier: GPL-2.0-or-later

//! The sentences of -status, for somebody who knows neither UniFi's nor
//! OpenWrt's inner workings. What is true here comes from the router.

use crate::status::Facts;
use device::RollbackReason;
use openwrt::Setup;
use serde::Serialize;
use translate::PlannedWLAN;

/// Something that matters, and whether this router does it.
#[derive(Debug, Serialize)]
pub(crate) struct Feature {
    pub(crate) name: &'static str,
    /// "works", "limited", "off" (an option), "no" or "never" (on any router)
    pub(crate) state: &'static str,
    why: String,
    fix: String,
}

/// A part of a WLAN that the router does not do, or all of it.
#[derive(Debug, Serialize)]
pub(crate) struct LeftOut {
    pub(crate) what: &'static str,
    pub(crate) why: String,
    fix: String,
    /// The words of the plan.
    detail: String,
}

pub(crate) fn band(code: &str) -> &'static str {
    match code {
        "ng" => "2.4 GHz",
        "6e" => "6 GHz",
        _ => "5 GHz",
    }
}

pub(crate) fn rollback(why: RollbackReason) -> &'static str {
    match why {
        RollbackReason::Interrupted => "The router was interrupted while it checked them.",
        RollbackReason::Apply => "OpenWrt did not accept a change.",
        RollbackReason::WiFi => "The Wi-Fi did not start with them.",
        RollbackReason::Controller | RollbackReason::Console => "UniFi could not be reached with them.",
        RollbackReason::Wired => "The router did not answer with them.",
        RollbackReason::Confirm => "They could not be confirmed.",
        RollbackReason::None | RollbackReason::Other(_) => "The reason is not known.",
    }
}

const SWITCH_ON: &str = "Switch Oxidair on in the settings below.";
const FT_RELAY: &str = "Switch on “Fast roaming to UniFi access points” under “More” in the settings.";

fn install(package: &str) -> String {
    format!("Open System → Software, press “Update lists” and install {package}.")
}

fn full_wifi(su: &Setup) -> String {
    if su.basic_wpad.is_empty() {
        "Needs a full Wi-Fi package, for example wpad-mbedtls.".into()
    } else {
        format!(
            "Needs the full Wi-Fi package {} instead of {}. The command for it is in the check “hostapd”.",
            su.basic_wpad.replacen("-basic", "", 1),
            su.basic_wpad
        )
    }
}

fn generation(gen: i64) -> String {
    // The radios tell 802.11ax, and nothing about what came after it
    if gen == 6 {
        "Wi-Fi 6 or newer".into()
    } else {
        format!("Wi-Fi {gen}")
    }
}

/// What the model that UniFi sees means for this router.
pub(crate) fn follows(f: &Facts<'_>, router: &models::AP) -> Vec<String> {
    let mut out = Vec::new();
    let m = &f.model;
    if f.snap.radios.is_empty() {
        return out;
    }
    // Without a mode of 802.11ac in the settings a radio keeps what it has
    let he = f.modes.iter().any(|mode| mode.contains("he"));
    if m.gen < router.gen && !he {
        out.push(format!(
            "This router can do {}. UniFi takes it for a {} with Wi-Fi {} and has no settings for more, so \
             the newer Wi-Fi stays off. Every device can still connect, newer ones only a bit slower.",
            generation(router.gen),
            m.display,
            m.gen
        ));
    } else if m.gen > router.gen {
        out.push(format!(
            "UniFi offers settings for Wi-Fi {}. This router can do Wi-Fi {} at most, so those settings \
             change nothing.",
            m.gen, router.gen
        ));
    }
    let has = |code: &str| router.bands.iter().any(|b| b == code);
    for code in ["ng", "na", "6e"] {
        let model_has = m.radios.iter().any(|r| r.band == code);
        if has(code) && !model_has {
            out.push(format!(
                "This router has a {} radio, a {} has none. UniFi cannot set it up.",
                band(code),
                m.display
            ));
        } else if model_has && !has(code) {
            out.push(format!(
                "A {} also has a {} radio. This router has none that is switched on, so UniFi's settings for \
                 it change nothing.",
                m.display,
                band(code)
            ));
        }
    }
    let same = |m: &models::Model| {
        m.gen == router.gen
            && m.radios.len() == router.bands.len()
            && m.radios.iter().all(|r| router.bands.iter().any(|b| b == r.band))
    };
    if !same(m) {
        if let Some(better) = models::suggest(router).iter().find(|m| same(m)) {
            out.push(format!(
                "{} ({}) is one that is closer to this router. Another model means that you adopt it again in UniFi.",
                better.display, better.code
            ));
        }
    }
    if out.is_empty() {
        out.push("The model fits this router.".into());
    }
    out
}

/// What the router does not do of a WLAN. The names of networks in a note are
/// cut off before its words are looked at: They are somebody else's text.
pub(crate) fn left_out(w: &PlannedWLAN, su: &Setup) -> Vec<LeftOut> {
    let mut out = Vec::new();
    if !w.off.is_empty() {
        let (why, fix) = off(&w.off, su);
        out.push(LeftOut { what: "Not on the air", why, fix, detail: w.off.clone() });
    }
    let name = base::quote(&w.ssid);
    for note in &w.notes {
        let note = note.replace(&name, "");
        let Some((_, text)) = note.split_once(": ") else { continue };
        if let Some((what, why, fix)) = limited(text, su) {
            out.push(LeftOut { what, why: why.into(), fix, detail: text.into() });
        }
    }
    out
}

/// Why a WLAN is left off. The reasons are those of the crate translate.
fn off(why: &str, su: &Setup) -> (String, String) {
    let has = |part: &str| why.contains(part);
    let (why, fix) = if has("radio not on this AP") {
        (
            "UniFi wants it on a radio that this router does not have, or that is switched off in OpenWrt.",
            "Switch the radio on under Network → Wireless, if there is one.".into(),
        )
    } else if has("(WEP)") {
        (
            "WEP is an old kind of password that anyone can break in minutes. Oxidair does not switch it on.",
            "Choose WPA2 or WPA3 for this network in UniFi.".into(),
        )
    } else if has("needs RADIUS") {
        ("The Wi-Fi package on this router cannot do logins over a server (WPA-Enterprise).", full_wifi(su))
    } else if has("MAC authentication") {
        (
            "It has no password, and the router cannot ask a server which devices may join. It would be open \
             to everybody.",
            "Give the network a password in UniFi.".into(),
        )
    } else if has("kmod-nft-bridge") {
        (
            "It belongs to a separate network (VLAN), and the router lacks the package that keeps such \
             networks apart.",
            install("kmod-nft-bridge"),
        )
    } else if has("LAN bridge change") {
        (
            "It belongs to a separate network (VLAN). An earlier change for it cut the router off from UniFi \
             and was taken back.",
            "Change the network settings of this access point in UniFi, then it tries again.".into(),
        )
    } else if has("capabilities unknown") {
        ("The router did not say yet what its Wi-Fi can do. It is tried again by itself.", String::new())
    } else if has("OWE") && has("not supported") {
        (
            "The Wi-Fi package on this router cannot do Enhanced Open (encryption without a password).",
            full_wifi(su),
        )
    } else if has("OWE") {
        (
            "This router cannot do Enhanced Open the way UniFi asks for it.",
            "Choose a password (WPA2 or WPA3) in UniFi, or a plain open network.".into(),
        )
    } else if has("PSK file") {
        (
            "Private passwords for single persons need a newer OpenWrt on this router.",
            "Update OpenWrt to 24.10 or later, or use one password for this network.".into(),
        )
    } else if has("PPSK") || has("private key") {
        (
            "This router cannot do private passwords for single persons the way UniFi asks for it.",
            "Use one password for this network in UniFi.".into(),
        )
    } else if has("local authentication settings") {
        (
            "Somebody has set up another login server for it in OpenWrt.",
            "Remove that under Network → Wireless, or leave the network off.".into(),
        )
    } else if has("Enterprise") || has("RADIUS") {
        (
            "This router cannot do logins over a server (WPA-Enterprise) the way UniFi asks for it.",
            "Use a password (WPA2 or WPA3) for this network in UniFi.".into(),
        )
    } else {
        ("This router does not know the security that UniFi asks for, and never uses a weaker one instead.", String::new())
    };
    (why.into(), fix)
}

fn limited(note: &str, su: &Setup) -> Option<(&'static str, &'static str, String)> {
    let has = |part: &str| note.contains(part);
    Some(if has("lacks it") {
        let what = if has("802.11r") {
            "Without fast roaming"
        } else if has("802.11k") {
            "Without the list of neighbours (802.11k)"
        } else {
            "Without roaming hints (802.11v)"
        };
        (
            what,
            "The Wi-Fi package on this router cannot do it. The network works all the same.",
            full_wifi(su),
        )
    } else if has("fast roaming to and from UniFi APs is not possible") {
        let fix = if su.veth { FT_RELAY.into() } else { install("kmod-veth") };
        (
            "Without fast roaming to UniFi access points",
            "Devices log in again when they move between this router and a UniFi access point. That takes a \
             moment longer.",
            fix,
        )
    } else if has("fast roaming") {
        (
            "Without fast roaming for some devices",
            "Another access point with this network does not offer it.",
            String::new(),
        )
    } else if has("Everybody with the password") {
        (
            "Without the check of single devices",
            "The router cannot ask a server which devices may join. Everybody with the password gets in.",
            "Keep the password to those who may join.".into(),
        )
    } else if has("rate limit does not cover") {
        (
            "Without a speed limit for some passwords",
            "The limit does not work for private passwords with a network of their own.",
            String::new(),
        )
    } else {
        return None;
    })
}

pub(crate) fn features(f: &Facts<'_>) -> Vec<Feature> {
    let mut out = Vec::new();
    let mut add =
        |name, state, why: &str, fix: String| out.push(Feature { name, state, why: why.into(), fix });
    let (su, has) = (f.setup, f.features);
    let none = String::new;

    if f.snap.radios.is_empty() {
        add(
            "Wi-Fi settings from UniFi",
            "no",
            "No Wi-Fi radio is switched on in OpenWrt.",
            "Switch it on under Network → Wireless.".into(),
        );
    } else if !f.running {
        add(
            "Wi-Fi settings from UniFi",
            "off",
            "Oxidair does not run. The Wi-Fi stays as it is, and changes in UniFi do not arrive.",
            SWITCH_ON.into(),
        );
    } else if !f.cfg.apply {
        add(
            "Wi-Fi settings from UniFi",
            "off",
            "“Only look” is on. UniFi's settings are received and not used.",
            "Switch off “Only look” in the settings below.".into(),
        );
    } else if !f.snap.off_radios.is_empty() {
        add(
            "Wi-Fi settings from UniFi",
            "limited",
            &format!(
                "They are not used for {}, which is switched off in OpenWrt.",
                f.snap.off_radios.join(", ")
            ),
            "Switch it on under Network → Wireless, if UniFi is to use it.".into(),
        );
    } else {
        add(
            "Wi-Fi settings from UniFi",
            "works",
            "Names, passwords, channels and power come from UniFi.",
            none(),
        );
    }
    if f.running {
        add("Devices and statistics in UniFi", "works", "UniFi shows who is connected and how well.", none());
    } else {
        add("Devices and statistics in UniFi", "off", "Oxidair does not run.", SWITCH_ON.into());
    }

    if !f.running {
        add(
            "Guest Wi-Fi",
            "off",
            "Oxidair does not run, so no guest can log in. After a restart of the router nothing keeps guests \
             out of your network.",
            "Switch Oxidair on, or switch the guest networks off.".into(),
        );
    } else if !su.nft {
        add(
            "Guest Wi-Fi",
            "no",
            "The router lacks the firewall program that keeps guests out of your network.",
            install("nftables"),
        );
    } else if !f.bridge {
        add(
            "Guest Wi-Fi",
            "no",
            "The router lacks the package that keeps guests out of your network. Do not use guest networks \
             without it.",
            install("kmod-nft-bridge"),
        );
    } else if let Err(why) = su.guest_lan() {
        add(
            "Guest Wi-Fi",
            "limited",
            &format!("Guests with a network of their own (VLAN) can go online. Guests in your home network cannot: {why}."),
            "Plug the cable to your network into a LAN socket.".into(),
        );
    } else {
        add(
            "Guest Wi-Fi",
            "works",
            "Guests reach the internet and not your devices. UniFi's login page works, too.",
            none(),
        );
    }
    if f.bridge {
        add("Separate networks (VLAN)", "works", "A Wi-Fi can belong to a network of its own.", none());
    } else {
        add(
            "Separate networks (VLAN)",
            "limited",
            "New ones wait, because the router lacks the package that keeps them apart.",
            install("kmod-nft-bridge"),
        );
    }

    if !has.r {
        add("Fast roaming (802.11r)", "no", "The Wi-Fi package on this router cannot do it.", full_wifi(su));
    } else if !f.cfg.ft_relay {
        add(
            "Fast roaming (802.11r)",
            "limited",
            "It works on this router alone. Between it and UniFi access points it is switched off.",
            FT_RELAY.into(),
        );
    } else if !su.veth {
        add(
            "Fast roaming (802.11r)",
            "limited",
            "It works on this router alone, not between it and UniFi access points.",
            install("kmod-veth"),
        );
    } else {
        add(
            "Fast roaming (802.11r)",
            "works",
            "Devices can move between this router and UniFi access points without a break.",
            none(),
        );
    }
    match (has.k, has.v) {
        (true, true) => {
            add(
                "Roaming hints (802.11k, 802.11v)",
                "works",
                "Devices are told about better access points.",
                none(),
            );
        }
        _ => add(
            "Roaming hints (802.11k, 802.11v)",
            if has.k || has.v { "limited" } else { "no" },
            "The Wi-Fi package on this router cannot do all of it.",
            full_wifi(su),
        ),
    }
    if f.tools.contains("usteerd") {
        add("Band steering", "works", "Devices are moved to the better band when UniFi asks for it.", none());
    } else {
        add(
            "Band steering",
            "no",
            "The program that moves devices to the better band is missing.",
            install("usteer"),
        );
    }
    if has.enterprise_unknown {
        add(
            "Login over a server (WPA-Enterprise)",
            "limited",
            "The router did not say whether it can do it.",
            none(),
        );
    } else if has.radius {
        add(
            "Login over a server (WPA-Enterprise)",
            "limited",
            "It works with the usual settings, and is not tested much.",
            none(),
        );
    } else {
        add(
            "Login over a server (WPA-Enterprise)",
            "no",
            "The Wi-Fi package on this router cannot do it.",
            full_wifi(su),
        );
    }
    if has.requires_psk_file {
        add(
            "Private passwords for single persons",
            "no",
            "This version of OpenWrt cannot do it.",
            "Update OpenWrt to 24.10 or later.".into(),
        );
    } else if has.apvlan.as_ref().is_none_or(std::collections::BTreeSet::is_empty) {
        add(
            "Private passwords for single persons",
            "limited",
            "They work without a separate network (VLAN) for each password. This router's radios cannot do that.",
            none(),
        );
    } else {
        add(
            "Private passwords for single persons",
            "works",
            "Each password can have a network of its own.",
            none(),
        );
    }
    if su.hostapd_cli {
        add("Blocking a device", "works", "It is thrown out at once.", none());
    } else {
        add(
            "Blocking a device",
            "limited",
            "It takes longer, and the Wi-Fi can restart for it.",
            install("hostapd-utils"),
        );
    }
    if su.nft || f.tools.contains("tc") {
        add("Speed limits", "works", "For a network and for single devices.", none());
    } else {
        add("Speed limits", "no", "The router lacks the programs for it.", install("nftables"));
    }

    if f.snap.ports.len() >= 2 {
        const SOCKETS: &str = "Ethernet sockets in UniFi";
        if f.model.rear_uplink_port() == 0 {
            add(
                SOCKETS,
                "no",
                &format!(
                    "UniFi does not show the sockets of a {}. They work as set up in OpenWrt.",
                    f.model.display
                ),
                "Choose a model for the wall, such as U6-IW, and adopt the router again.".into(),
            );
        } else if f.snap.ports.iter().any(|p| !p.switch.is_empty()) {
            add(
                SOCKETS,
                "limited",
                "UniFi shows them. Changes have to be made in OpenWrt, because of the kind of switch in this router.",
                none(),
            );
        } else {
            add(SOCKETS, "works", "UniFi shows them and can set them up.", none());
        }
    }
    const OWN: &str = "A separate network for managing the router";
    if !f.snap.mgmt_port.is_empty() {
        let vlan = f.snap.mgmt_port.rsplit('.').next().unwrap_or_default();
        let why = format!("The router is managed in VLAN {vlan}, as chosen in UniFi (Network Override).");
        add(OWN, "works", &why, none());
    } else if f.cfg.mesh_up || f.cfg.mesh_down {
        add(
            OWN,
            "no",
            "UniFi can show such a network (Network Override). The router stays in the one it is in while a \
             connection without a cable is switched on.",
            "Switch off both connections without a cable in the settings below.".into(),
        );
    } else if f.snap.ports.iter().any(|p| !p.switch.is_empty()) {
        add(
            OWN,
            "no",
            "UniFi can show such a network (Network Override). The router stays in the one it is in, because of \
             the kind of switch in it.",
            none(),
        );
    } else {
        add(
            OWN,
            "works",
            "Choose it in UniFi under Network Override. When UniFi does not answer there, the router goes back \
             by itself.",
            none(),
        );
    }
    if f.cfg.mesh_up {
        add(
            "Connection to UniFi without a cable (mesh)",
            "works",
            "When the cable is out, the router connects over the Wi-Fi of another access point.",
            none(),
        );
    } else {
        add(
            "Connection to UniFi without a cable (mesh)",
            "off",
            "The router needs its cable.",
            "See “More” in the settings below.".into(),
        );
    }
    if f.cfg.mesh_down {
        add(
            "Other access points connect over this one",
            "limited",
            "It is on. It is not tested with a real UniFi access point.",
            none(),
        );
    } else {
        add(
            "Other access points connect over this one",
            "off",
            "Other access points of your UniFi need their own cable, or another one to connect over.",
            "See “More” in the settings below.".into(),
        );
    }

    // On no router, and why that is so
    add(
        "Firmware updates from UniFi",
        "never",
        "Never, on purpose: UniFi's firmware would destroy this router. Oxidair refuses it.",
        "Update OpenWrt instead, and ignore the offer in UniFi.".into(),
    );
    add(
        "Debug Terminal in UniFi",
        "never",
        "On purpose: It would open full access to the router over a server of somebody else.",
        "Use SSH or this web page.".into(),
    );
    add(
        "Support file in UniFi",
        "never",
        "It is meant for the support of Ubiquiti, who do not look after this router.",
        "Use “oxidair -doctor -anon” when you ask for help.".into(),
    );
    // What needs attention comes first
    let order = ["no", "limited", "off", "works", "never"];
    out.sort_by_key(|f| order.iter().position(|state| *state == f.state));
    out
}
