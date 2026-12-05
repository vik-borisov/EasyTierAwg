use std::{collections::BTreeSet, future::Future, net::SocketAddr, time::Duration};

use futures::{FutureExt as _, StreamExt as _, stream::FuturesUnordered};
use rand::seq::index::sample;

use crate::foundation::time;

const ADDRESS_STAGGER: Duration = Duration::from_millis(300);
const MAX_ADDRESSES: usize = 4;

pub(super) fn select_targets(
    addresses: Vec<SocketAddr>,
    consecutive_failures: usize,
    check_target: impl Fn(SocketAddr) -> anyhow::Result<()>,
) -> anyhow::Result<(SocketAddr, Vec<SocketAddr>)> {
    let mut seen = BTreeSet::new();
    let mut allowed = Vec::new();
    let mut last_rejection = None;
    for addr in addresses {
        // The resolver already filters by IP family. Keep this constraint
        // explicit here so the alternate never changes the family.
        if allowed
            .first()
            .is_some_and(|first: &SocketAddr| first.is_ipv4() != addr.is_ipv4())
            || !seen.insert(addr)
        {
            continue;
        }
        match check_target(addr) {
            Ok(()) => allowed.push(addr),
            Err(error) => last_rejection = Some(error),
        }
    }

    let Some(&primary) = allowed.first() else {
        return Err(last_rejection.unwrap_or_else(|| anyhow::anyhow!("no usable WSS address")));
    };
    if consecutive_failures > 0 {
        // Give each address a full attempt after a failure. A faster TCP
        // listener with a broken WSS handshake cannot win every retry.
        let next = consecutive_failures % allowed.len();
        return Ok((allowed[next], Vec::new()));
    }

    let alternatives = allowed.into_iter().skip(1).collect::<Vec<_>>();
    if alternatives.len() < MAX_ADDRESSES {
        return Ok((primary, alternatives));
    }
    // Keep resolver order on short answers. Sample a changing subset of a
    // longer answer so addresses past the cap remain eligible across attempts.
    let mut sampled = sample(
        &mut rand::thread_rng(),
        alternatives.len(),
        MAX_ADDRESSES - 1,
    )
    .into_vec();
    sampled.sort_unstable();
    Ok((
        primary,
        sampled
            .into_iter()
            .map(|index| alternatives[index])
            .collect(),
    ))
}

pub(super) async fn connect<T, F, D>(
    primary: SocketAddr,
    alternatives: Vec<SocketAddr>,
    dial: D,
) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
    D: Fn(SocketAddr) -> F,
{
    let mut alternatives = alternatives.into_iter().peekable();
    let mut pending = FuturesUnordered::new();
    let start = |addr| dial(addr).map(move |result| (addr, result));
    pending.push(start(primary));
    let mut last_error = None;

    // Dropping the race cancels the outstanding TCP futures. The reconnect
    // caller owns the deadline shared with DNS, TLS and peer admission.
    while !pending.is_empty() {
        let complete = if alternatives.peek().is_none() {
            pending.next().await
        } else {
            tokio::select! {
                biased;
                complete = pending.next() => complete,
                _ = time::sleep(ADDRESS_STAGGER) => None,
            }
        };
        if let Some((addr, result)) = complete {
            match result {
                Ok(socket) => return Ok(socket),
                Err(error) => {
                    tracing::debug!(%addr, %error, "WSS address TCP dial failed");
                    last_error = Some(error);
                }
            }
        }
        if let Some(addr) = alternatives.next() {
            pending.push(start(addr));
        }
    }
    Err(last_error.expect("at least the primary TCP dial failed"))
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, future};

    use super::{super::RetryBackoff, *};

    const FIRST: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        443,
    );
    const SECOND: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)),
        443,
    );
    const THIRD: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 3)),
        443,
    );

    #[test]
    fn wss_addresses_keep_order_family_and_individual_policy() {
        let v6 = "[2001:db8::1]:443".parse().unwrap();
        let checked = RefCell::new(Vec::new());
        let targets = select_targets(vec![FIRST, FIRST, v6, SECOND, THIRD], 0, |addr| {
            checked.borrow_mut().push(addr);
            anyhow::ensure!(addr != SECOND, "address denied");
            Ok(())
        })
        .unwrap();
        assert_eq!(targets, (FIRST, vec![THIRD]));
        assert_eq!(checked.into_inner(), [FIRST, SECOND, THIRD]);
    }

    #[test]
    fn wss_addresses_bound_the_count_without_replacing_primary() {
        let addresses = (1..=16)
            .map(|last| SocketAddr::from(([192, 0, 2, last], 443)))
            .collect::<Vec<_>>();
        let (primary, alternatives) = select_targets(addresses.clone(), 0, |_| Ok(())).unwrap();
        assert_eq!(primary, FIRST);
        assert_eq!(alternatives.len(), MAX_ADDRESSES - 1);
        assert!(
            alternatives
                .iter()
                .all(|addr| addresses[1..].contains(addr))
        );
        assert!(alternatives.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[tokio::test(start_paused = true)]
    async fn wss_addresses_retry_a_slow_healthy_endpoint_after_upgrade_failure() {
        let attempt = |backoff: Option<&RetryBackoff>| {
            let failures = RetryBackoff::failure_count(backoff);
            async move {
                let (primary, alternatives) =
                    select_targets(vec![FIRST, SECOND], failures, |_| Ok(())).unwrap();
                let tcp_winner = connect(primary, alternatives, |addr| async move {
                    if addr == SECOND {
                        time::sleep(ADDRESS_STAGGER * 2).await;
                    }
                    Ok(addr)
                })
                .await?;
                anyhow::ensure!(tcp_winner == SECOND, "WSS Upgrade failed");
                Ok::<_, anyhow::Error>(tcp_winner)
            }
        };

        assert_eq!(
            attempt(None).await.unwrap_err().to_string(),
            "WSS Upgrade failed"
        );
        let backoff = RetryBackoff::after_failure(None, ADDRESS_STAGGER);
        assert_eq!(attempt(Some(&backoff)).await.unwrap(), SECOND);
    }

    #[tokio::test(start_paused = true)]
    async fn wss_addresses_retry_immediately_after_tcp_error() {
        let began = time::Instant::now();
        let socket = connect(FIRST, vec![SECOND], |addr| async move {
            anyhow::ensure!(addr != FIRST, "refused");
            Ok(addr)
        })
        .await
        .unwrap();
        assert_eq!(socket, SECOND);
        assert_eq!(began.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn wss_addresses_can_reach_third_when_the_first_two_stall() {
        let began = time::Instant::now();
        let socket = connect(FIRST, vec![SECOND, THIRD], |addr| async move {
            if addr != THIRD {
                future::pending::<()>().await;
            }
            Ok(addr)
        })
        .await
        .unwrap();
        assert_eq!(socket, THIRD);
        assert_eq!(began.elapsed(), ADDRESS_STAGGER * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn wss_addresses_keep_a_slow_primary_after_an_alternate_error() {
        let began = time::Instant::now();
        let attempted = RefCell::new(Vec::new());
        let socket = connect(FIRST, vec![SECOND], |addr| {
            attempted.borrow_mut().push((addr, began.elapsed()));
            async move {
                anyhow::ensure!(addr == FIRST, "alternate refused");
                time::sleep(Duration::from_secs(3)).await;
                Ok(addr)
            }
        })
        .await
        .unwrap();
        assert_eq!(socket, FIRST);
        assert_eq!(
            attempted.into_inner(),
            [(FIRST, Duration::ZERO), (SECOND, ADDRESS_STAGGER)]
        );
        assert_eq!(began.elapsed(), Duration::from_secs(3));
    }
}
