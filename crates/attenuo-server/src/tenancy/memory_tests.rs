//! What a tenant's files take in memory at the bounds of [`crate::tenancy::bounds`].

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;

use crate::config::{Config, TenancySection};
use crate::state::AppState;
use crate::tenancy::spec;
use crate::test_memory::measure;

const MIB: u64 = 1024 * 1024;

fn sections() -> String {
    "[policy]\npolicies_path = \"policy.cedar\"\n".to_owned()
}

/// `n` identity providers whose `client_ids` have `ids` agents each.
fn client_ids(n: usize, ids: usize) -> String {
    let mut out = String::new();
    for i in 0..n {
        write!(
            out,
            "[[idps]]\nissuer = \"https://idp.example/{i}\"\n\
             jwks_url = \"https://idp.example/{i}/jwks\"\n[idps.client_ids]\n"
        )
        .unwrap();
        for a in 0..ids {
            writeln!(out, "a{a:05} = \"x\"").unwrap();
        }
    }
    out
}

/// `n` agents with the keys at a URL, each with a CA file of its own in `dir`.
fn agents_with_ca_files(dir: &Path, n: usize) -> String {
    let ca = rcgen::generate_simple_self_signed(["ca.test".to_owned()]).unwrap();
    let mut out = String::new();
    for i in 0..n {
        std::fs::write(dir.join(format!("ca{i}.pem")), ca.cert.pem()).unwrap();
        write!(
            out,
            "[[agents]]\nid = \"a{i:05}\"\njwks_url = \"https://idp.example/agents/{i}\"\n\
             ca_pem_path = \"ca{i}.pem\"\n"
        )
        .unwrap();
    }
    out
}

/// `n` agents with the same CA file of eight CAs in `dir`, each below the one before it and with
/// a name of 20 KB, and a CRL of each. Their lists of them differ in order and rule: 32 ways.
fn agents_with_crls(dir: &Path, n: usize) -> String {
    use rcgen::{CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber};
    let now = time::OffsetDateTime::now_utc();
    let day = time::Duration::DAY;
    let mut above: Option<(CertificateParams, KeyPair)> = None;
    let mut file = String::new();
    for i in 0..8u64 {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let name = format!("{i}{}", "n".repeat(20_000));
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.serial_number = Some(SerialNumber::from(i + 1));
        (params.not_before, params.not_after) = (now - day, now + day);
        let key = KeyPair::generate().unwrap();
        let cert = match &above {
            None => params.self_signed(&key),
            Some((params_above, key_above)) => {
                params.signed_by(&key, &Issuer::from_params(params_above, key_above))
            }
        };
        file += &cert.unwrap().pem();
        let crl = rcgen::CertificateRevocationListParams {
            this_update: now - day,
            next_update: now + day,
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        let crl = crl.signed_by(&Issuer::from_params(&params, &key)).unwrap();
        std::fs::write(dir.join(format!("{i}.crl")), crl.der()).unwrap();
        above = Some((params, key));
    }
    std::fs::write(dir.join("cas.pem"), file).unwrap();
    let mut out = String::new();
    for i in 0..n {
        let crls: String = (0..8)
            .map(|k| format!("\"{}.crl\",", (i + k) % 8))
            .collect();
        let rule = |bit: usize| ["refuse", "allow"][i / bit % 2];
        write!(
            out,
            "[[agents]]\nid = \"a{i:05}\"\ntls_client_ca_pem_path = \"cas.pem\"\n\
             tls_client_auth_san_dns = \"a{i}.example\"\ntls_client_crl_paths = [{crls}]\n\
             tls_client_crl_stale = \"{}\"\ntls_client_crl_missing = \"{}\"\n",
            rule(8),
            rule(16)
        )
        .unwrap();
    }
    out
}

/// The files that take most within the bounds: as many parts as a file may have, most of them in
/// small tables and maps, a large policy file, and a CA file of its own for each of as many
/// agents as may have one. Reading and checking them, and the state made from them, stay under
/// fixed numbers of bytes. The config reference gives what a server's process was measured to
/// take with them (`docs/reference/config.md`, "How much memory a tenant takes"): when this
/// test fails, a list or a field costs more than it did, and those numbers are wrong too.
///
/// The files are apart, so that each number follows from few things. The third has long names of
/// CAs, which the agents that check CRLs share. The last is mostly what a parse takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_dearest_files_of_a_tenant_take_a_bounded_memory() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let (tenants, keys) = (root.join("tenants"), root.join("keys"));
    std::fs::create_dir(&keys).unwrap();
    for name in ["lists", "grants", "crls", "lines"] {
        std::fs::create_dir_all(tenants.join(name)).unwrap();
    }

    let lists = tenants.join("lists");
    let rule = "forbid(principal, action, resource) when { context has a && context.a == 1 };\n";
    let most = usize::try_from(TenancySection::default().max_policy_bytes).unwrap();
    // A quarter of the largest, for the time it takes: what it costs follows from its size.
    std::fs::write(
        lists.join("policy.cedar"),
        rule.repeat(most / 4 / rule.len()),
    )
    .unwrap();
    let toml = sections() + &client_ids(32, 5_900) + &agents_with_ca_files(&lists, 1_024);
    std::fs::write(lists.join(spec::TENANT_FILE), toml).unwrap();

    let grants = tenants.join("grants");
    let permit = "permit(principal, action, resource);";
    std::fs::write(grants.join("policy.cedar"), permit).unwrap();
    let mut toml = sections();
    for i in 0..9_000 {
        let tools: String = (0..15).map(|t| format!("\"s:t{t}\",")).collect();
        write!(
            toml,
            "[[root_grants]]\nissuer = \"https://idp.example/0\"\nagent = \"a{i:05}\"\n\
             capabilities = [{tools}]\n"
        )
        .unwrap();
    }
    std::fs::write(grants.join(spec::TENANT_FILE), toml).unwrap();

    let crls = tenants.join("crls");
    std::fs::write(crls.join("policy.cedar"), permit).unwrap();
    let toml = sections() + &agents_with_crls(&crls, 2_000);
    std::fs::write(crls.join(spec::TENANT_FILE), toml).unwrap();

    // What a parse alone takes: tables in tables, then line ends up to the largest file.
    let lines = tenants.join("lines");
    std::fs::write(lines.join("policy.cedar"), permit).unwrap();
    let mut toml = sections();
    for i in 0..3 {
        write!(
            toml,
            "[[root_grants]]\nissuer = \"https://idp.example/0\"\nagent = \"a{i}\"\n\
             capabilities = [\"s:t\"]\n[root_grants.attributes]\n"
        )
        .unwrap();
        for k in 0..820 {
            writeln!(toml, "k{k}{} = 1", ".a".repeat(79)).unwrap();
        }
    }
    let most = usize::try_from(crate::tenancy::paths::MAX_TENANT_FILE_BYTES).unwrap();
    toml += &"\n".repeat(most - toml.len());
    std::fs::write(lines.join(spec::TENANT_FILE), toml).unwrap();

    let mut config = Config::from_toml(
        "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
         [server.forwarded_client_cert]\nlisten = \"[::1]:18110\"\n\
         trusted_peers = [\"127.0.0.1\"]\n[admin]\nserve_on_main_listener = true\n",
    )
    .unwrap();
    config.admin.token = Some("0123456789abcdef".repeat(2));
    config.tenancy = Some(TenancySection {
        enabled: true,
        directory: Some(tenants.clone()),
        egress_allow: vec!["idp.example".into()],
        keys_directory: Some(keys),
        ..TenancySection::default()
    });
    let state = Arc::new(AppState::from_config_with_tenancy_for_tests(&config).unwrap());

    for (name, at_read, at_build, held) in [
        ("lists", 118 * MIB, 125 * MIB, 105 * MIB),
        ("grants", 70 * MIB, 75 * MIB, 70 * MIB),
        ("crls", 25 * MIB, 21 * MIB, 10 * MIB),
        ("lines", 470 * MIB, 470 * MIB, 165 * MIB),
    ] {
        let id = attenuo_core::TenantId::parse(name).unwrap();
        let (spec, keys) = state.tenants().routable(&id).expect(name);
        let dir = tenants.clone();
        let (read, built) = state
            .blocking(move |app| {
                let tenancy = app.tenancy().unwrap();
                let (loaded, peak, left) = measure(|| {
                    let cx = tenancy.load_context(time::OffsetDateTime::now_utc(), None);
                    spec::load(&dir, &spec.id, &cx).unwrap()
                });
                drop(loaded);
                let (built, build_peak, state) =
                    measure(|| crate::tenancy::runtime::read_and_build(app, &spec, &keys).unwrap());
                drop(built);
                Ok::<_, anyhow::Error>(((peak, left), (build_peak, state)))
            })
            .await
            .unwrap();
        eprintln!("{name}: read {read:?}, built {built:?}");
        assert!(read.0 < at_read, "{name}: {} bytes at a read", read.0);
        assert!(built.0 < at_build, "{name}: {} bytes at a build", built.0);
        let kept = read.1 + built.1;
        assert!(kept < held, "{name}: {kept} bytes held");
    }
}
