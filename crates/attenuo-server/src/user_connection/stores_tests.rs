//! A refresh against the stores themselves, whose values are sealed: on SQLite, and on Postgres
//! also when another node takes the lead while the tool is asked.
//!
//! The Postgres database comes from `ATTENUO_TEST_POSTGRES_URL`, as for
//! `tests/cluster_postgres.rs`: without it these tests print why and pass, unless
//! `ATTENUO_REQUIRE_POSTGRES=1`.

use attenuo_audit::value_seal::testing::TestSealing;
use attenuo_audit::{NewConnectionId, SqliteLeaseStore};

use super::*;

/// One process: its memory, its client of the tool and its host, on a store.
struct Node {
    logins: Arc<Logins<FakeTool>>,
    tool: FakeTool,
    host: Arc<FakeHost>,
    store: Arc<dyn UserConnectionsIn>,
    /// Makes the keys of the calls, and nothing else.
    bed: Bed,
}

impl Node {
    fn on(store: Arc<dyn UserConnectionsIn>) -> Self {
        let (tool, host) = (FakeTool::default(), Arc::new(FakeHost::default()));
        let (bed, settings) = (bed(), settings(|_| ()));
        let connections = connections_of(&host, UnderWay::new());
        connections.put_in_force(&settings);
        let tools = settings.providers.keys();
        let tools = tools.map(|name| (name.clone(), tool.clone())).collect();
        let logins = Logins::new(
            bed.tenant.clone(),
            settings,
            tools,
            connections,
            store.clone(),
            host.clone(),
        );
        Self {
            logins: Arc::new(logins),
            tool,
            host,
            store,
            bed,
        }
    }

    fn user() -> ConnectionUser {
        ConnectionUser::new(alice().issuer, alice().user_key).unwrap()
    }

    /// Alice signs in and has the refresh token `tracker+alice+1`.
    fn sign_in(&self) {
        let refresh = Zeroizing::new("tracker+alice+1".into());
        let kept = self.bed.kept(&alice());
        let kept = kept.with_token(CredentialKind::RefreshToken, refresh);
        let (tenant, now) = (&self.bed.tenant, self.bed.wall());
        self.store
            .put_user_connection(
                tenant,
                NewConnectionId::random().unwrap(),
                "tracker",
                &Self::user(),
                &kept.unwrap(),
                now,
            )
            .unwrap();
    }

    /// The version and the token of Alice's row.
    fn row(&self) -> (u64, Option<String>) {
        let row = self
            .store
            .user_connection(&self.bed.tenant, "tracker", &Self::user());
        let row = row.unwrap().unwrap();
        let token = row.credential.map(|c| c.token().to_owned());
        (row.at.version, token)
    }

    async fn needs_sign_in(&self) -> bool {
        let settings = self.logins.settings().providers["tracker"].clone();
        self.logins.needs_sign_in(&alice(), &settings).await
    }

    /// Does a call of Alice get the access token `text`?
    async fn gets(&self, text: &str) -> Result<bool, No> {
        let settings = self.logins.settings().providers["tracker"].clone();
        let key = self.bed.key("tracker", &alice(), "planner");
        let (got, _) = self.logins.get(&alice(), &key, &settings).await?;
        Ok(UserCredential::new(&key, text, None).unwrap() == got)
    }
}

/// A sign-in, two refreshes by two processes one after the other, and a refusal.
async fn a_login_lives_and_ends_on(store: Arc<dyn UserConnectionsIn>) {
    let first = Node::on(store.clone());
    assert!(first.needs_sign_in().await);
    assert_eq!(first.gets("").await, Err(No::SignIn));
    first.sign_in();
    let first = Node::on(store.clone());
    assert!(!first.needs_sign_in().await);
    assert_eq!(first.gets("access+tracker+alice+2").await, Ok(true));
    assert_eq!(first.row(), (2, Some("tracker+alice+2".into())));

    let second = Node::on(store.clone());
    assert_eq!(second.gets("access+tracker+alice+3").await, Ok(true));
    assert_eq!(second.tool.asked(), ["tracker+alice+2"]);
    assert_eq!(second.row(), (3, Some("tracker+alice+3".into())));

    let third = Node::on(store);
    third
        .tool
        .answer(|_, _| async move { Err(AskError::Refused) });
    assert_eq!(third.gets("").await, Err(No::SignIn));
    assert_eq!(third.row(), (4, None));
    assert_eq!(third.host.ended().len(), 1);
    assert!(third.needs_sign_in().await);
    // Another process reads the same, and asks no tool.
    let fourth = Node::on(third.store.clone());
    assert!(fourth.needs_sign_in().await);
    assert_eq!(fourth.gets("").await, Err(No::SignIn));
    assert!(fourth.tool.asked().is_empty());
}

#[tokio::test]
async fn a_login_lives_and_ends_on_sqlite() {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let store = store.with_value_sealing(Arc::new(TestSealing::default()));
    a_login_lives_and_ends_on(Arc::new(store)).await;
}

#[cfg(feature = "postgres")]
mod postgres {
    use attenuo_audit::postgres::lead_for_tests;
    use attenuo_audit::{Fence, PasswordSource, PostgresConfig, PostgresLeaseStore};

    use super::*;

    /// A schema of its own, dropped at the end of the test.
    struct Schema {
        config: PostgresConfig,
        /// The owner's handle, outside the fence.
        admin: PostgresLeaseStore,
        sealing: Arc<TestSealing>,
    }

    impl Schema {
        /// `None` (after saying why) without a test database.
        fn new(test: &str) -> Option<Self> {
            let Ok(url) = std::env::var("ATTENUO_TEST_POSTGRES_URL") else {
                let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1");
                assert!(!required, "ATTENUO_TEST_POSTGRES_URL is not set");
                eprintln!("{test}: skipped, ATTENUO_TEST_POSTGRES_URL is not set");
                return None;
            };
            let mut config = PostgresConfig::new(url);
            if std::env::var_os("PGPASSWORD").is_some() {
                config.password = PasswordSource::Env("PGPASSWORD".into());
            }
            config.schema = format!("pglogins_{}", uuid::Uuid::new_v4().simple());
            PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
            let admin = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
            Some(Self {
                config,
                admin,
                sealing: Arc::default(),
            })
        }

        /// A node that takes the lead, and does not notice when it loses it.
        fn leader(&self) -> Arc<dyn UserConnectionsIn> {
            let over = "UPDATE cluster_lease SET lease_until = now() - interval '1 hour' \
                        WHERE node_id IS NOT NULL";
            self.admin.execute_batch(over).unwrap();
            let fence = lead_for_tests(&self.config).expect("lead it");
            let store = PostgresLeaseStore::open(&self.config, &fence).unwrap();
            Arc::new(store.with_value_sealing(self.sealing.clone()))
        }
    }

    impl Drop for Schema {
        fn drop(&mut self) {
            let drop = format!("DROP SCHEMA {} CASCADE", self.config.schema);
            if let Err(e) = self.admin.execute_batch(&drop) {
                eprintln!("the schema {} is left: {e}", self.config.schema);
            }
        }
    }

    #[tokio::test]
    async fn a_login_lives_and_ends_on_postgres() {
        let Some(schema) = Schema::new("a_login_lives_and_ends_on_postgres") else {
            return;
        };
        a_login_lives_and_ends_on(schema.leader()).await;
    }

    /// Another node takes the lead while the tool is asked, and leaves the row as it is. The
    /// version is still the one that the old node read, so only the fence keeps it away.
    #[tokio::test]
    async fn a_takeover_that_leaves_the_row_on_postgres() {
        let test = "a_takeover_that_leaves_the_row_on_postgres";
        for refused in [false, true] {
            let Some(schema) = Schema::new(test) else {
                return;
            };
            let old = Arc::new(Node::on(schema.leader()));
            old.sign_in();
            let go = Arc::new(tokio::sync::Notify::new());
            let wait = go.clone();
            old.tool.answer(move |token, _| {
                let wait = wait.clone();
                async move {
                    wait.notified().await;
                    match refused {
                        true => Err(AskError::Refused),
                        false => Ok(rotated(&token)),
                    }
                }
            });
            let call = {
                let old = old.clone();
                tokio::spawn(async move { old.gets("access+tracker+alice+2").await })
            };
            while old.tool.asked().is_empty() {
                sleep(Duration::from_millis(5)).await;
            }
            let new = Node::on(schema.leader());
            go.notify_one();
            let got = call.await.unwrap();
            assert!(got.is_err(), "{refused}: {got:?}");
            let row = (1, Some("tracker+alice+1".to_owned()));
            assert_eq!(new.row(), row, "{refused}");
            assert!(old.host.ended().is_empty(), "{refused}");
            let under_way = old.logins.connections().under_way();
            assert_eq!(under_way.stop(Duration::from_secs(1)).await, 0);
        }
    }

    /// Another node takes the lead while the tool is asked. What the old one gets is neither
    /// stored nor given out, and a refusal that it gets marks nothing: the row is the new
    /// leader's.
    #[tokio::test]
    async fn a_takeover_while_the_tool_is_asked_on_postgres() {
        let test = "a_takeover_while_the_tool_is_asked_on_postgres";
        for refused in [false, true] {
            let Some(schema) = Schema::new(test) else {
                return;
            };
            let old = Arc::new(Node::on(schema.leader()));
            old.sign_in();
            let go = Arc::new(tokio::sync::Notify::new());
            let wait = go.clone();
            old.tool.answer(move |token, _| {
                let wait = wait.clone();
                async move {
                    wait.notified().await;
                    match refused {
                        true => Err(AskError::Refused),
                        false => Ok(rotated(&token)),
                    }
                }
            });
            let call = {
                let old = old.clone();
                tokio::spawn(async move { old.gets("access+tracker+alice+2").await })
            };
            while old.tool.asked().is_empty() {
                sleep(Duration::from_millis(5)).await;
            }

            let new = Node::on(schema.leader());
            // The tool is within its grace period and gives another pair.
            new.tool
                .answer(|token, _| async move { Ok(rotated(&next(&token))) });
            assert_eq!(new.gets("access+tracker+alice+3").await, Ok(true));
            assert_eq!(new.tool.asked(), ["tracker+alice+1"]);
            let row = (2, Some("tracker+alice+3".to_owned()));
            assert_eq!(new.row(), row);

            go.notify_one();
            let got = call.await.unwrap();
            assert!(got.is_err(), "{refused}: {got:?}");
            let known = old.logins.connections().to_search_for(&alice());
            let given = known.appears_in(b"access+tracker+alice+2");
            assert!(!given, "{refused}: put in memory");
            assert!(old.host.ended().is_empty(), "{refused}");
            assert_eq!(new.row(), row, "{refused}");
            assert!(!new.needs_sign_in().await);
        }
    }
}
