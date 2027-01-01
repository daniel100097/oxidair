// SPDX-License-Identifier: GPL-2.0-or-later

//! Reads an OpenWrt access point and changes its settings with a way back.

pub mod client;
pub mod restore;

pub use client::{Client, Target};

mod channel_use;
pub(crate) use channel_use::current_survey;
mod led;
mod rainbow;
mod satisfaction;
mod scan;
mod unifi;
pub use led::*;
pub use rainbow::*;
pub use satisfaction::*;
pub use scan::*;
pub use unifi::*;
mod collect;
pub use collect::*;
mod dump;
pub use dump::*;
mod linkwatch;
pub use linkwatch::watch_links;
mod lldp;
pub use lldp::*;
mod port_mib;
pub(crate) use port_mib::PortMIBs;
mod port_vlan_linux;
mod report;
pub use report::*;
mod radio_report;
mod swconfig;
mod wired;
pub(crate) use wired::port_names;

pub mod acs;
#[cfg(test)]
mod management_tests;
pub mod mesh;
pub mod meshdown;
pub mod meshparent;
mod meshpeers;
#[cfg(test)]
mod robust_tests;
mod rrm_scan;
pub use rrm::own_other_bands;
pub mod roam;
pub mod rrm;

pub use acs::{pick_channel, ACSFailure};
pub use meshparent::{mesh_serials, other_parent, parse_mesh_bss, pick_parent, MeshBSS};
pub use roam::{BSSInfo, BTMRequest, RoamAssist, ROAM_EVERY, ROAM_IDLE};
pub use rrm::{neighbor_element, parse_roaming_peers, Neighbor, RoamingPeer, RoamingPeers};

mod guest;
mod guest_arp;
mod guest_binding;
mod guest_dns;
mod guest_syn_linux;
mod guest_sys;
mod guest_time;
mod guest_vlan;
mod guestifs;
mod guestkick;
mod nftwatch;
mod nftwatch_linux;
pub use guest::{
    portal_query, GuestTable, Prefix, ERR_GUEST_OPEN, GUEST_DNS_PORT, PORTAL_MARK, PORTAL_PORT,
    PORTAL_VLAN_PORT, REDIRECT_MARK,
};
pub use guest_arp::ERR_GUEST_GATEWAY;
pub use guest_binding::{neighbor_macs, GuestGrant, GuestStation};
pub use guest_syn_linux::{on_guest_vlan, save_syn, sender_mac};
pub use guest_vlan::{GuestVLAN, ERR_GUEST_RULES};
pub use guestifs::{GuestNames, WifiState};
pub use guestkick::{
    ERR_GUEST_ELSEWHERE, ERR_GUEST_NONE, ERR_GUEST_NOT_SERVED, ERR_GUEST_OTHER_SSID, ERR_GUEST_VLAN,
};
pub use nftwatch::NFTWatch;
mod actions;
mod apply;
#[cfg(test)]
mod apply_golden_tests;
mod bcfilt;
mod beep;
mod clock;
#[cfg(test)]
mod guest_golden_tests;
#[cfg(test)]
mod guest_testutil;
mod liveacl;
mod qos;
mod schedule;
mod setup;
mod shape;
mod snmp;
mod steering;
#[cfg(test)]
mod testing;
mod users;

pub use actions::BAN_TIME;
pub use apply::{uci_batch, Applied, ApplyError, Health, HealthState, LiveLists};
pub use clock::{ClockGuard, ClockRepair, CLOCK_TOLERANCE};
pub use liveacl::live_acl;
pub use qos::IfLimit;
pub use restore::{restore_at_boot, Rollback};
pub use setup::{setup_script, Setup};
pub use shape::{ClientRate, IfShape};
pub use snmp::{snmp_config, SNMP_CONF};
