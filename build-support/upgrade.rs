// Used by picket-core's build script and its release configuration tests.
fn upgrade_floor(content: &str, target: &str) -> Result<String, String> {
    let doc: serde_json::Value = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let floor = doc["upgrade_floor"].as_str().ok_or("missing upgrade_floor")?;
    let releases = doc["releases"].as_array().ok_or("missing releases")?;
    let mut previous = None;
    for release in releases {
        let name = release.as_str().ok_or("expected a release version")?;
        let version = picket_version::three_numbers(name).ok_or_else(|| format!("bad release {name}"))?;
        let [a, b, c] = version;
        if name != format!("{a}.{b}.{c}") || previous.is_some_and(|v| v >= version) {
            return Err(format!("expected canonical, strictly increasing versions at {name}"));
        }
        previous = Some(version);
    }
    if releases.last().and_then(serde_json::Value::as_str) != Some(target) {
        return Err(format!("releases must end with the workspace version {target}"));
    }
    if !releases.iter().any(|v| v == floor) {
        return Err(format!("upgrade_floor {floor} is not a listed release"));
    }
    Ok(floor.to_owned())
}
