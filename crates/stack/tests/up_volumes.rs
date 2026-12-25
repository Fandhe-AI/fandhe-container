//! `up` のボリューム計画の結合試験（STACK-1・STACK-8・CRI-7・REPAIR-12・#4950）。
//!
//! 公開 API だけで、TOML の定義から用意するボリュームとマウントが決まることと、断るときの `code`・終了コードを照合する。

use fandhe_container_stack::cli::{ProjectName, VolumePlan, VolumePlanError, plan_volumes};
use fandhe_container_stack::schema::ComposeToml;

fn plan(toml: &str) -> Result<VolumePlan, VolumePlanError> {
    let doc: ComposeToml = toml::from_str(toml).expect("toml");
    let project = ProjectName::new("shop").expect("project");
    plan_volumes(&project, &doc.services, &doc.volumes)
}

/// STACK-8: 参照された宣言だけを `<project>.<名前>` で用意し、サービスごとに書かれた順のマウントを返す。
#[test]
fn stack_8_4950_volumes_are_planned_from_a_definition() {
    let plan = plan(
        r#"
[services.api]
image = "api"
volumes = ["db:/data:ro", "Cache.1:/var/cache"]
[services.db]
image = "db"
volumes = ["db:/var/lib/db:rw"]
[services.web]
image = "web"
[volumes.db]
[volumes."Cache.1"]
driver = "local"
external = false
[volumes.unused]
driver = "nfs"
"#,
    )
    .expect("plan");
    assert_eq!(
        plan.required().collect::<Vec<_>>(),
        ["shop.Cache.1", "shop.db"]
    );
    let mounts = |service| {
        plan.mounts_for(service)
            .iter()
            .map(|m| (m.volume(), m.destination(), m.read_only()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        mounts("api"),
        [
            ("shop.db", "/data", true),
            ("shop.Cache.1", "/var/cache", false)
        ]
    );
    assert_eq!(mounts("db"), [("shop.db", "/var/lib/db", false)]);
    assert_eq!(mounts("web"), []);
}

/// STACK-1・STACK-8: 断る理由の種別ごとに、`code` と終了コードが決まる。
#[test]
fn stack_8_4950_rejected_volumes_have_a_code_and_an_exit_code() {
    for (entry, definition, code, exit) in [
        ("db", "", "INVALID_ARGUMENT", 2),
        ("other:/data", "", "INVALID_ARGUMENT", 2),
        ("/srv:/data", "", "UNIMPLEMENTED", 8),
        ("db:/data", "external = true", "UNIMPLEMENTED", 8),
        ("db:/data", "driver = \"io-share\"", "UNIMPLEMENTED", 8),
    ] {
        let toml = format!(
            "[services.a]\nimage = \"x\"\nvolumes = [\"{entry}\"]\n[volumes.db]\n{definition}\n"
        );
        let e = plan(&toml).unwrap_err();
        assert_eq!(
            (e.code(), e.exit_code().get()),
            (code, exit),
            "{entry} {definition}"
        );
    }
}

/// SEC-1: 1 サービスの件数が上限を超えたら、計画を作らずに断る。
#[test]
fn stack_8_4950_too_many_volumes_are_rejected() {
    let entries = "\"db:/data\",".repeat(1025);
    let e = plan(&format!(
        "[services.a]\nimage = \"x\"\nvolumes = [{entries}]\n[volumes.db]\n"
    ))
    .unwrap_err();
    assert_eq!(
        (e.code(), e.exit_code().get(), e.message()),
        ("INVALID_ARGUMENT", 2, "too many service volumes")
    );
}

/// SEC-1: 長すぎるサービス名と `volumes` の要素は、計画を作らずに断る。
#[test]
fn stack_8_4950_too_long_values_are_rejected() {
    for (service, dir) in [
        ("s".repeat(192), "d".into()),
        ("a".into(), "d".repeat(5000)),
    ] {
        let e = plan(&format!(
            "[services.{service}]\nimage = \"x\"\nvolumes = [\"db:/{dir}\"]\n[volumes.db]\n"
        ))
        .unwrap_err();
        assert_eq!(
            (e.code(), e.exit_code().get(), e.message()),
            (
                "INVALID_ARGUMENT",
                2,
                "service name or service volume is too long"
            )
        );
    }
}
