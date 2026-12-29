// Used by picket-core's build script and its release configuration tests.

/// The floor in `packaging/upgrade.json`, for a build with the version `target`. The file lists plain
/// releases: that of a pre-release version is its `X.Y.Z`.
fn upgrade_floor(content: &str, target: &str) -> Result<String, String> {
    let doc: serde_json::Value = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let floor = doc["upgrade_floor"].as_str().ok_or("missing upgrade_floor")?;
    let releases = doc["releases"].as_array().ok_or("missing releases")?;
    let mut previous = None;
    for release in releases {
        let name = release.as_str().ok_or("expected a release version")?;
        let version = picket_version::three_numbers(name)
            .filter(|_| picket_version::is_release_version(name))
            .ok_or_else(|| format!("bad release {name}"))?;
        if previous.is_some_and(|v| v >= version) {
            return Err(format!("expected strictly increasing versions at {name}"));
        }
        previous = Some(version);
    }
    if previous.is_none() || previous != picket_version::release_numbers(target) {
        return Err(format!("releases must end with the X.Y.Z of the workspace version {target}"));
    }
    if !releases.iter().any(|v| v == floor) {
        return Err(format!("upgrade_floor {floor} is not a listed release"));
    }
    Ok(floor.to_owned())
}
