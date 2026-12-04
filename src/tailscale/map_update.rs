//! Apply Headscale peer deltas to the map received on the same control stream.
//! An unsupported delta needs a fresh full map before forwarding can resume.
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// On an unsupported frame the caller discards the partially updated map.
pub(super) fn apply(map: &mut Value, delta: &Value) -> Option<()> {
    let fields = delta.as_object()?;
    for field in fields.keys() {
        match field.as_str() {
            "ControlTime" | "KeepAlive" | "PingRequest" | "UserProfiles" | "SSHPolicy" | "Node"
            | "Peers" | "PeersChanged" | "PeersRemoved" | "PeersChangedPatch" | "OnlineChange"
            | "PeerSeenChange" | "PacketFilter" | "PacketFilters" => {}
            _ => return None,
        }
    }

    if let Some(node) = fields.get("Node") {
        node.as_object()?;
        map["Node"] = node.clone();
    }

    update_peers(map, fields)?;
    if fields.contains_key("PacketFilter") || fields.contains_key("PacketFilters") {
        update_filters(map, fields)?;
    }
    Some(())
}

fn update_peers(map: &mut Value, fields: &Map<String, Value>) -> Option<()> {
    if let Some(list) = fields.get("Peers") {
        if !list.as_array()?.is_empty() {
            map["Peers"] = list.clone();
            return Some(());
        }
    }
    let mut peers = BTreeMap::new();
    match map["Peers"].take() {
        Value::Array(existing) => {
            for peer in existing {
                peers.insert(peer["ID"].as_u64()?, peer);
            }
        }
        Value::Null => {}
        _ => return None,
    }
    if let Some(removed) = fields.get("PeersRemoved") {
        for id in removed.as_array()? {
            peers.remove(&id.as_u64()?);
        }
    }
    if let Some(changed) = fields.get("PeersChanged") {
        for peer in changed.as_array()? {
            peers.insert(peer["ID"].as_u64()?, peer.clone());
        }
    }
    if let Some(seen) = fields.get("PeerSeenChange") {
        for (id, value) in seen.as_object()? {
            if let Some(peer) = peers.get_mut(&id.parse().ok()?) {
                peer["LastSeen"] = if value.as_bool()? {
                    chrono::Utc::now().to_rfc3339().into()
                } else {
                    Value::Null
                };
            }
        }
    }
    if let Some(online) = fields.get("OnlineChange") {
        for (id, value) in online.as_object()? {
            if let Some(peer) = peers.get_mut(&id.parse().ok()?) {
                peer["Online"] = value.as_bool()?.into();
            }
        }
    }
    if let Some(patches) = fields.get("PeersChangedPatch") {
        for patch in patches.as_array()? {
            let peer = peers.get_mut(&patch["NodeID"].as_u64()?)?;
            for (key, value) in patch.as_object()? {
                match key.as_str() {
                    "NodeID" => {}
                    "Online" | "LastSeen" | "Endpoints" => peer[key] = value.clone(),
                    _ => return None,
                }
            }
        }
    }
    map["Peers"] = Value::Array(peers.into_values().collect());

    Some(())
}

fn update_filters(map: &mut Value, fields: &Map<String, Value>) -> Option<()> {
    // PacketFilter is the legacy spelling of the named "base" filter.
    let mut filters = match map["PacketFilters"].take() {
        Value::Object(filters) => filters,
        Value::Null => Map::new(),
        _ => return None,
    };
    let base = map["PacketFilter"].take();
    if !base.is_null() {
        filters.entry("base").or_insert(base);
    }
    if let Some(base) = fields.get("PacketFilter") {
        base.as_array()?;
        filters.insert("base".into(), base.clone());
    }
    if let Some(changes) = fields.get("PacketFilters") {
        let changes = changes.as_object()?;
        if changes.get("*") == Some(&Value::Null) {
            filters.clear();
        }
        for (key, rules) in changes {
            if rules.is_null() {
                filters.remove(key);
            } else {
                rules.as_array()?;
                filters.insert(key.clone(), rules.clone());
            }
        }
    }
    map["PacketFilters"] = Value::Object(filters);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn headscale_peer_changes_replace_routes_and_filters_on_the_same_stream() {
        let mut map = json!({
            "Node":{"ID":1}, "Peers":[{"ID":2,"AllowedIPs":["100.64.0.2/32"]},{"ID":3}],
            "PacketFilter":[{"old":true}], "PacketFilters":{"extra":[{"old":true}]}
        });
        let update = json!({
            "PeersChanged":[{"ID":2,"AllowedIPs":[]},{"ID":4}],
            "PeersRemoved":[3], "ControlTime":"now", "UserProfiles":[],
            "PacketFilters":{"*":null,"base":[]}
        });
        assert!(apply(&mut map, &update).is_some());
        assert_eq!(map["Peers"], json!([{"ID":2,"AllowedIPs":[]},{"ID":4}]));
        assert_eq!(map["PacketFilters"], json!({"base":[]}));
        assert!(map["PacketFilter"].is_null());
        assert!(apply(
            &mut map,
            &json!({"PeersChangedPatch":[{"NodeID":4,"Online":false}]})
        )
        .is_some());
        assert_eq!(map["Peers"][1]["Online"], false);
        assert!(apply(
            &mut map,
            &json!({"PeersChangedPatch":[{"NodeID":4,"KeyExpiry":"now"}]})
        )
        .is_none());
    }
}
