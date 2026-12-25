//! Whether two Postgres URLs name the same database, for a command that is given a target and the
//! config of its servers.

use std::collections::BTreeSet;

use tokio_postgres::config::Host;

use super::PostgresConfig;

const DEFAULT_PORT: u16 = 5432;

impl PostgresConfig {
    /// Whether the URLs of `self` and `other` name one database: the same database name, at an
    /// address that both list. The user is not compared, since the owner of a schema and its
    /// servers log in as two. `false` also for a URL that does not parse. Two names of one server
    /// (a pooler, a socket, an address in place of a name) count as two, so `false` is a reason
    /// to ask and not to refuse.
    pub fn names_the_database_of(&self, other: &Self) -> bool {
        match (named(&self.url), named(&other.url)) {
            (Some(a), Some(b)) => a.name == b.name && a.shares_an_address_with(&b),
            _ => false,
        }
    }
}

/// Where a URL leads: hosts and `hostaddr`s with their ports, and the name of the database.
struct Named {
    hosts: BTreeSet<(String, u16)>,
    addresses: BTreeSet<(String, u16)>,
    name: String,
}

impl Named {
    /// A `hostaddr` is what a connection goes to, so two URLs that both have one are compared by
    /// it alone.
    fn shares_an_address_with(&self, other: &Self) -> bool {
        if !self.addresses.is_empty() && !other.addresses.is_empty() {
            return !self.addresses.is_disjoint(&other.addresses);
        }
        let all = |n: &Self| {
            n.hosts
                .union(&n.addresses)
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        !all(self).is_disjoint(&all(other))
    }
}

/// Where `url` leads; its database is named as the user when it names none.
fn named(url: &str) -> Option<Named> {
    let pg: tokio_postgres::Config = url.parse().ok()?;
    let ports = pg.get_ports();
    let port = |i: usize| match ports {
        [] => DEFAULT_PORT,
        [one] => *one,
        many => many.get(i).copied().unwrap_or(DEFAULT_PORT),
    };
    let hosts = pg.get_hosts().iter().map(|h| match h {
        Host::Tcp(name) => name.to_ascii_lowercase(),
        #[cfg(unix)]
        Host::Unix(dir) => dir.display().to_string(),
    });
    let addresses = pg.get_hostaddrs().iter().map(ToString::to_string);
    let with_port = |(i, at)| (at, port(i));
    Some(Named {
        hosts: hosts.enumerate().map(with_port).collect(),
        addresses: addresses.enumerate().map(with_port).collect(),
        name: pg.get_dbname().or(pg.get_user())?.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_urls_name_one_database_by_its_name_at_a_shared_address() {
        let same = |a: &str, b: &str| {
            let (a, b) = (PostgresConfig::new(a), PostgresConfig::new(b));
            assert_eq!(a.names_the_database_of(&b), b.names_the_database_of(&a));
            a.names_the_database_of(&b)
        };
        let url = "postgres://owner@db.example/attenuo";
        assert!(same(url, "postgres://app@DB.example:5432/attenuo"));
        assert!(same(url, "host=other,db.example user=app dbname=attenuo"));
        assert!(same("postgres://attenuo@db.example", url), "the user's");
        assert!(same("host=a,b port=1,2 dbname=d", "host=b port=2 dbname=d"));
        assert!(!same(
            "host=a,b port=1,2 dbname=d",
            "host=b port=1 dbname=d"
        ));
        assert!(same(
            "host=x hostaddr=10.0.0.1 dbname=d",
            "host=10.0.0.1 dbname=d"
        ));
        assert!(!same(
            "host=x hostaddr=10.0.0.1 dbname=d",
            "host=x hostaddr=10.0.0.2 dbname=d"
        ));
        assert!(same(
            "host=x hostaddr=10.0.0.1 dbname=d",
            "host=y hostaddr=10.0.0.1 dbname=d"
        ));
        for other in [
            "postgres://owner@db2.example/attenuo",
            "postgres://owner@db.example:5433/attenuo",
            "postgres://owner@db.example/attenuo2",
            "not a url",
        ] {
            assert!(!same(url, other), "{other}");
        }
        assert!(!same("not a url", "not a url"));
    }
}
