//! Exercise the operator's actual prompts, including cancellation and revisiting
//! an existing installation. No deployment or real controller is involved.

use std::io::Cursor;
use unifi_voucher_proxy::{
    config::Config,
    setup::{self, Editor},
};

fn first_setup() -> &'static str {
    "1\ndefault\nhttps://unifi.example.test\nUNIFI_API_KEY\n-\n2\nreception\nFront desk\nreception\nsite-a\nen\nno\nDay pass:60:1:1\n3\nalice\ndefault\nreception\nsite-a\n1\n5\n60\n-\n5\nyes\n"
}

fn run(path: &std::path::Path, input: &str) -> anyhow::Result<String> {
    let mut output = Vec::new();
    setup::run(path, &mut Cursor::new(input), &mut output)?;
    Ok(String::from_utf8(output).unwrap())
}

#[test]
fn guided_first_setup_produces_a_valid_private_config_without_plaintext_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let output = run(&path, first_setup()).unwrap();
    assert!(
        output.contains("Review: 1 controller(s), 1 configuration profile(s), 1 token(s)"),
        "{output}"
    );
    let document = std::fs::read_to_string(&path).unwrap();
    let cfg = Config::validate_document(&document).unwrap();
    assert_eq!(cfg.tokens[0].client_profile.as_deref(), Some("reception"));
    assert!(!cfg.tokens[0].has_scope(unifi_voucher_proxy::config::Scope::VouchersRevoke));
    assert_eq!(
        cfg.controllers[0].api_key_env.as_deref(),
        Some("UNIFI_API_KEY")
    );
    assert!(!document.contains("uvp_"));
    assert!(!document.contains("api_key ="));
    assert!(output.contains("Client token for alice (shown once): uvp_"));
    let secret = output
        .lines()
        .find(|l| l.starts_with("Client token for alice"))
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap();
    let auth = unifi_voucher_proxy::auth::Authenticator::new(&cfg.tokens).unwrap();
    assert_eq!(auth.authenticate(secret).unwrap().name, "alice");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn cancel_or_end_of_input_does_not_create_a_config_or_reveal_tokens() {
    for input in [
        "0\n",
        "1\ndefault\n",
        first_setup().split("5\nyes").next().unwrap(),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut output = Vec::new();
        let _ = setup::run(&path, &mut Cursor::new(input), &mut output);
        assert!(!path.exists());
        assert!(!String::from_utf8(output).unwrap().contains("uvp_"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[test]
fn invalid_draft_cannot_replace_an_existing_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let original = std::fs::read_to_string(&path).unwrap();
    let mut editor = Editor::open(&path).unwrap();
    editor.document.remove("tokens");
    assert!(editor.save().is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn revisiting_setup_preserves_comments_keys_and_hashes_and_makes_a_backup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let original = format!(
        "# Keep this operator comment\n{}",
        std::fs::read_to_string(&path).unwrap()
    );
    std::fs::write(&path, &original).unwrap();
    let old = Config::validate_document(&original).unwrap();
    let output = run(
        &path,
        "3\nbob\ndefault\nreception\nsite-a\n2\n5\n60\n-\n5\nyes\n",
    )
    .unwrap();
    let edited = std::fs::read_to_string(&path).unwrap();
    assert!(edited.starts_with("# Keep this operator comment"));
    let new = Config::validate_document(&edited).unwrap();
    assert_eq!(new.tokens.len(), 2);
    assert_eq!(new.tokens[0].hash, old.tokens[0].hash);
    assert_eq!(
        new.controllers[0].api_key_env,
        old.controllers[0].api_key_env
    );
    assert!(output.contains("Client token for bob"));
    assert!(!output.contains("Client token for alice"));
    let backup = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().contains(".backup-"))
        .unwrap();
    assert_eq!(std::fs::read_to_string(backup).unwrap(), original);
}

#[test]
fn concurrent_file_changes_are_refused_instead_of_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let editor = Editor::open(&path).unwrap();
    std::fs::write(&path, "# edited outside setup\n").unwrap();
    assert!(editor
        .save()
        .unwrap_err()
        .to_string()
        .contains("changed since"));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "# edited outside setup\n"
    );
}

#[test]
fn token_rotation_and_revocation_keep_other_tokens_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    run(
        &path,
        "3\nbob\ndefault\nreception\nsite-a\n2\n5\n60\n-\n5\nyes\n",
    )
    .unwrap();
    let before = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    run(
        &path,
        "3\nalice\ndefault\nreception\nsite-a\nkeep\n5\n60\n-\nyes\n4\nbob\n5\nyes\n",
    )
    .unwrap();
    let after = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(after.tokens.len(), 1);
    assert_eq!(after.tokens[0].name, "alice");
    assert_ne!(before.tokens[0].hash, after.tokens[0].hash);
}

#[cfg(unix)]
#[test]
fn setup_refuses_symlink_destinations() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.toml");
    std::fs::write(&real, "do not change").unwrap();
    let link = dir.path().join("config.toml");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(Editor::open(&link).is_err());
    assert_eq!(std::fs::read_to_string(real).unwrap(), "do not change");
}

#[test]
fn guided_listener_and_audit_settings_are_saved_and_unrelated_options_survive() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.example.test".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let input = format!(
        "6\nhttps\n0.0.0.0:8443\n{}\n{}\n7\n3\n60\n20\n100\n50\n{}\n-\n5\nyes\n",
        cert_path.display(),
        key_path.display(),
        dir.path().join("audit.jsonl").display()
    );
    run(&path, &input).unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(cfg.server.bind.port(), 8443);
    assert!(cfg.server.tls.is_some());
    assert_eq!(cfg.limits.max_vouchers_per_day, 50);
    assert_eq!(cfg.limits.rate_limit_per_minute, 20);
    assert!(cfg.audit.file.is_some());
    let output = run(&path, "6\nreverse_proxy\n0.0.0.0:8080\nno\n0\n").unwrap();
    assert!(output.contains("Not changed:"));
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(cfg.server.tls.is_some());
    run(
        &path,
        "6\nreverse_proxy\n0.0.0.0:8080\nyes\n7\n3\n60\n20\n100\n0\n-\n-\n5\nyes\n",
    )
    .unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(cfg.server.tls.is_none());
    assert!(cfg.audit.file.is_none());
}

#[test]
fn adding_a_controller_preserves_legacy_tokens_and_the_service_environment_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let mut doc: toml_edit::DocumentMut = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    let mut controller = doc
        .remove("controllers")
        .unwrap()
        .into_array_of_tables()
        .unwrap()
        .get(0)
        .unwrap()
        .clone();
    controller.remove("api_key_env");
    controller.remove("name");
    doc["controller"] = toml_edit::Item::Table(controller);
    doc["tokens"]
        .as_array_of_tables_mut()
        .unwrap()
        .get_mut(0)
        .unwrap()
        .remove("controller");
    std::fs::write(&path, doc.to_string()).unwrap();
    run(
        &path,
        "1\nbranch\nhttps://branch.example.test\nBRANCH_KEY\n-\n5\nyes\n",
    )
    .unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(cfg.controllers.len(), 2);
    assert_eq!(cfg.tokens[0].controller.as_deref(), Some("default"));
    assert_eq!(
        cfg.controllers[0].api_key_env.as_deref(),
        Some("UVP_CONTROLLER__API_KEY")
    );
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_unifi-voucher-proxy"))
        .args(["check-config", "--config", path.to_str().unwrap()])
        .env("UVP_CONTROLLER__API_KEY", "dummy-legacy-key")
        .env("BRANCH_KEY", "dummy-branch-key")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!String::from_utf8_lossy(&result.stdout).contains("dummy-legacy-key"));
}

#[test]
fn existing_inline_key_and_fingerprint_list_survive_an_edit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let mut doc: toml_edit::DocumentMut = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    let mut controller = doc
        .remove("controllers")
        .unwrap()
        .into_array_of_tables()
        .unwrap()
        .get(0)
        .unwrap()
        .clone();
    controller.remove("api_key_env");
    controller["api_key"] = toml_edit::value("DUMMY_INLINE_KEY_NEVER_PRINT");
    controller["tls"]["fingerprint_sha256"] = toml_edit::value("a".repeat(64));
    doc["controller"] = toml_edit::Item::Table(controller);
    std::fs::write(&path, doc.to_string()).unwrap();
    let output = run(
        &path,
        "1\ndefault\nhttps://changed.example.test\n-\n\n5\nno\n5\nyes\n",
    )
    .unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        cfg.controllers[0].api_key.expose(),
        "DUMMY_INLINE_KEY_NEVER_PRINT"
    );
    assert_eq!(
        cfg.controllers[0].tls.fingerprint_sha256.as_ref().unwrap(),
        &vec!["a".repeat(64)]
    );
    assert!(!output.contains("DUMMY_INLINE_KEY_NEVER_PRINT"));
}

#[test]
fn invalid_inputs_can_be_corrected_without_saving_a_partial_edit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let original = std::fs::read_to_string(&path).unwrap();
    for input in [
        "99\n0\n",
        "4\nmissing\n0\n",
        "3\n\n0\n",
        "3\nbob\ndefault\nreception\n\n0\n",
        "1\ndefault\nhttp://unifi.example.test\n0\n",
        "1\ndefault\nhttps://[invalid\n0\n",
        "1\ndefault\nunifi.example.test\n-\n0\n",
        "1\ndefault\nhttps://unifi.example.test\nUNIFI_API_KEY\nbad-fingerprint\n0\n",
        "2\nreception\nFront desk\nreception\nsite-a\nen\nmaybe\n0\n",
        "2\nreception\nFront desk\nreception\nsite-a\nen\nno\nbad-preset\n0\n",
        "3\nalice\nmissing-controller\n0\n",
        "3\nalice\ndefault\nmissing-profile\n0\n",
        "3\nalice\ndefault\nreception\nsite-a\nwrong-role\n0\n",
        "3\nalice\ndefault\nreception\nsite-a\nkeep\n0\n0\n",
        "3\nalice\ndefault\nreception\nsite-a\nkeep\n5\n60\n-\nmaybe\n0\n",
        "6\nbad-mode\n0\n",
        "6\nhttps\n127.0.0.1:8443\n/nonexistent/cert\n/nonexistent/key\n0\n",
    ] {
        let output = run(&path, input).unwrap();
        assert!(output.contains("Not changed:"), "{input}: {output}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn first_setup_refuses_saving_before_it_has_a_controller_and_token() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let output = run(&path, "5\nyes\n4\nmissing\n0\n").unwrap();
    assert!(output.contains("Cannot save:"));
    assert!(!path.exists());
}

#[test]
fn malformed_files_are_refused_without_exposing_their_contents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "api_key = \"DUMMY_SECRET_MALFORMED").unwrap();
    let error = Editor::open(&path).err().unwrap();
    assert!(!format!("{error:#}").contains("DUMMY_SECRET"));
    std::fs::write(&path, "tokens = []").unwrap();
    assert!(run(&path, "0\n").is_err());
    assert!(Editor::open(dir.path()).is_err());
    std::fs::write(&path, " ".repeat(1024 * 1024 + 1)).unwrap();
    assert!(Editor::open(&path).is_err());
}

#[test]
fn the_binary_exposes_and_runs_the_setup_command() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_unifi-voucher-proxy"))
        .args(["setup", "--config", path.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), b"0\n").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("Cancelled"));
    assert!(!path.exists());
}

#[test]
fn maintaining_profiles_can_clear_defaults_and_leave_a_token_unmanaged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    run(&path,"2\nreception\nMain office\nstandard\n-\n-\nyes\n-\n3\nalice\ndefault\n-\nsite-a\n3\n5\n60\n-\nno\n5\nyes\n").unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(cfg.client_profiles[0].default_site.is_none());
    assert!(cfg.client_profiles[0].language.is_none());
    assert!(cfg.client_profiles[0].voucher_presets.is_empty());
    assert!(cfg.client_profiles[0].allow_custom_vouchers);
    assert!(cfg.tokens[0].client_profile.is_none());
    assert!(cfg.tokens[0].has_scope(unifi_voucher_proxy::config::Scope::VouchersRevoke));
    // Revisiting a permissive profile keeps that choice as the prompt default.
    let output = run(&path, "2\nreception\n\n\n\n\n\n-\n0\n").unwrap();
    assert!(output.contains("Allow custom vouchers: yes or no [yes]"));
}

#[test]
fn ending_input_at_any_setup_prompt_keeps_the_file_absent_and_tokens_private() {
    let input = first_setup();
    for (end, _) in input.match_indices('\n') {
        if end + 1 == input.len() {
            continue;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut output = Vec::new();
        let _ = setup::run(&path, &mut Cursor::new(&input[..=end]), &mut output);
        assert!(!path.exists());
        assert!(!String::from_utf8(output).unwrap().contains("uvp_"));
    }
}

#[test]
fn a_closed_output_stream_aborts_before_any_configuration_is_saved() {
    struct ClosedAfter(usize);
    impl std::io::Write for ClosedAfter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.0 -= bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let input = first_setup().replace("5\nyes\n", "5\nno\n0\n");
    let dir = tempfile::tempdir().unwrap();
    let reference = run(&dir.path().join("reference.toml"), &input).unwrap();
    for limit in std::iter::once(0).chain(reference.match_indices('\n').map(|(i, _)| i)) {
        let path = dir.path().join("config.toml");
        let _ = setup::run(&path, &mut Cursor::new(&input), &mut ClosedAfter(limit));
        assert!(!path.exists());
    }
}

#[test]
fn a_named_legacy_controller_can_receive_and_maintain_a_new_unmanaged_token() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let mut doc: toml_edit::DocumentMut = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    let mut controller = doc
        .remove("controllers")
        .unwrap()
        .into_array_of_tables()
        .unwrap()
        .get(0)
        .unwrap()
        .clone();
    controller.remove("api_key_env");
    controller["name"] = toml_edit::value("school");
    doc["controller"] = toml_edit::Item::Table(controller);
    doc["tokens"]
        .as_array_of_tables_mut()
        .unwrap()
        .get_mut(0)
        .unwrap()["controller"] = toml_edit::value("school");
    std::fs::write(&path, doc.to_string()).unwrap();
    run(
        &path,
        "3\nbob\nschool\n-\nsite-a\n2\n5\n60\n2099-01-01T00:00:00Z\n5\nyes\n",
    )
    .unwrap();
    run(&path, "3\nbob\n\n\n\n\n\n\n\nno\n5\nyes\n").unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(cfg.tokens[1].client_profile.is_none());
    assert!(cfg.tokens[1].expires_at.is_some());
    assert_eq!(
        cfg.controller.as_ref().unwrap().api_key_env.as_deref(),
        Some("UVP_CONTROLLER__API_KEY")
    );
}

#[test]
fn filesystem_metadata_errors_are_returned_without_starting_a_draft() {
    let dir = tempfile::tempdir().unwrap();
    // A filename longer than the filesystem's component limit fails metadata
    // inspection itself, rather than being treated as a missing config file.
    let path = dir.path().join("x".repeat(1024));
    let err = Editor::open(&path)
        .err()
        .expect("an invalid filesystem path must be refused");
    assert!(err.downcast_ref::<std::io::Error>().is_some());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_controller_only_draft_can_be_expanded_before_any_tokens_exist() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let original =
        "[controller]\nhost = \"https://unifi.example.test\"\napi_key = \"dummy-fixture-key\"\n";
    std::fs::write(&path, original).unwrap();
    let output = run(
        &path,
        "1\nbranch\nbranch.example.test\nBRANCH_KEY\n-\n5\n0\n",
    )
    .unwrap();
    assert!(output.contains("Draft updated"));
    assert!(output.contains("no tokens configured"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn listener_defaults_work_for_existing_configurations_without_a_server_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let mut doc: toml_edit::DocumentMut = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    doc.remove("server");
    std::fs::write(&path, doc.to_string()).unwrap();
    run(&path, "6\nreverse_proxy\n\n5\nyes\n").unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(cfg.server.bind.to_string(), "127.0.0.1:8080");
    assert!(cfg.server.tls.is_none());
    let mut doc: toml_edit::DocumentMut = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    doc.remove("server");
    std::fs::write(&path, doc.to_string()).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.example.test".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    run(
        &path,
        &format!(
            "6\nhttps\n\n{}\n{}\n5\nyes\n",
            cert_path.display(),
            key_path.display()
        ),
    )
    .unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(cfg.server.bind.to_string(), "0.0.0.0:8443");
    assert!(cfg.server.tls.is_some());
}

#[test]
fn ending_input_during_listener_or_limits_maintenance_leaves_the_existing_file_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let original = std::fs::read_to_string(&path).unwrap();
    for input in [
        "6\nreverse_proxy\n127.0.0.1:8080\n0\n",
        "7\n10\n43200\n60\n120\n50\n-\n-\n0\n",
    ] {
        for (end, _) in input.match_indices('\n') {
            let mut output = Vec::new();
            let _ = setup::run(&path, &mut Cursor::new(&input[..=end]), &mut output);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
            assert!(!String::from_utf8(output).unwrap().contains("uvp_"));
        }
    }
}

#[test]
fn new_tokens_inherit_the_configured_global_limit_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let output = run(
        &path,
        "7\n3\n60\n20\n100\n50\n-\n-\n3\nbob\ndefault\nreception\nsite-a\n1\n\n\n-\n5\nyes\n",
    )
    .unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(cfg.tokens[1].max_vouchers_per_request, Some(3));
    assert_eq!(cfg.tokens[1].max_validity_minutes, Some(60));
    assert!(output.contains("Maximum vouchers per request [3]"));
    assert!(output.contains("Maximum validity in minutes [60]"));
}

#[test]
fn guided_sqlite_audit_can_be_enabled_retained_and_disabled_without_opening_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let database = dir.path().join("audit.sqlite3");
    run(&path, first_setup()).unwrap();
    let output = run(
        &path,
        &format!(
            "7\n10\n43200\n60\n120\n0\n-\n{}\n5\nyes\n",
            database.display()
        ),
    )
    .unwrap();
    assert!(output.contains(&format!("Audit SQLite: {}", database.display())));
    let config = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(config.audit.sqlite, Some(database.clone()));
    assert!(
        !database.exists(),
        "offline setup must not open the audit database"
    );
    run(&path, "7\n\n\n\n\n\n\n\n5\nyes\n").unwrap();
    let config = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(config.audit.sqlite, Some(database));
    run(&path, "7\n\n\n\n\n\n-\n-\n5\nyes\n").unwrap();
    let config = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(config.audit.sqlite.is_none());
}

#[test]
fn revisiting_a_controller_preserves_every_approved_certificate_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let pins = vec!["a".repeat(64), "b".repeat(64)];
    run(
        &path,
        &format!("1\ndefault\n\n\n{}\n5\nyes\n", pins.join(",")),
    )
    .unwrap();
    run(&path, "1\ndefault\n\n\n\n5\nyes\n").unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        cfg.controllers[0].tls.fingerprint_sha256.as_ref(),
        Some(&pins)
    );
}

#[test]
fn a_non_table_controller_entry_is_reported_without_destroying_the_original_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let original = "controller = 42\n";
    std::fs::write(&path, original).unwrap();
    let output = run(
        &path,
        "1\ndefault\nhttps://unifi.example.test\nUNIFI_API_KEY\n-\n0\n",
    )
    .unwrap();
    assert!(output.contains("controller must be a table"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn guided_journal_is_separate_explicit_and_reviewed_without_creating_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let db = dir.path().join("shared.sqlite");
    let out = run(&path, &format!("8\n{}\nyes\n42\n5\nyes\n", db.display())).unwrap();
    let cfg = Config::validate_document(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(cfg.journal.sqlite.as_ref(), Some(&db));
    assert!(cfg.journal.include_codes);
    assert_eq!(cfg.journal.max_entries, 42);
    assert!(!db.exists());
    assert!(out.contains("server-readable, not E2E encrypted"));
    let out = run(&path, "8\n-\nno\n100000\n5\nyes\n").unwrap();
    assert!(out.contains("Shared journal: disabled"));
    for input in [
        "8\n-\nmaybe\n0\n",
        "8\n-\nno\n0\n0\n",
        "8\n-\nno\n1000001\n0\n",
    ] {
        let result = run(&path, input).unwrap();
        assert!(
            result.contains("answer yes or no")
                || result.contains("maximum entries must be")
                || result.contains("whole number")
                || result.contains("value must be positive")
        );
    }
}

#[test]
fn journal_prompt_end_of_input_preserves_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    run(&path, first_setup()).unwrap();
    let original = std::fs::read_to_string(&path).unwrap();
    for input in ["8\n", "8\n-\n", "8\n-\nno\n"] {
        assert!(run(&path, input).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }
}
