// Test of net/socket/client_socket_pool_manager_impl.cc translated from
// naiveproxy-go e610e492 internal/net/socket/client_socket_pool_manager_impl_test.go.

use std::rc::Rc;

use super::transport_client_socket_pool_test::*;
use super::*;
use crate::internal::base::{SingleThreadTaskExecutor, TimeDelta};
use crate::internal::net::base::*;

#[test]
fn test_pool_manager() {
    let executor = SingleThreadTaskExecutor::new();
    let runner = executor.task_runner();
    let proxy = ProxyChain::new(Some(&[ProxyServer::new(
        ProxyScheme::SchemeHTTPS,
        HostPortPair {
            host: "proxy.test".to_string(),
            port: 443,
        },
    )]));
    for (chain, limit, group) in [(direct_proxy_chain(), 256, 6), (proxy.clone(), 128, 6)] {
        let m = PoolManager::new(&runner, PoolLimits::default());
        m.close_idle_sockets();
        assert!(m.pool.borrow().is_none(), "cleanup created the first pool");
        let p = m.get_socket_pool(&chain).unwrap();
        assert_eq!(
            (
                p.socket_soft_cap.get(),
                p.max_sockets_per_group.get(),
                p.used_idle_socket_timeout
            ),
            (limit, group, TimeDelta::from_seconds(300)),
            "unexpected defaults"
        );
        assert!(
            Rc::ptr_eq(&p, &m.get_socket_pool(&chain).unwrap()),
            "different pools for one chain"
        );
        let s = PoolSocket::new(true);
        p.add_idle_socket(s.clone(), &p.get_or_create_group(&preamble(1)));
        m.close_idle_sockets();
        assert_eq!(s.closed.get(), 1, "retained an idle socket");
        no_pool_sockets(&p);
        m.close();
        assert!(
            m.get_socket_pool(&chain).is_none(),
            "created a pool after shutdown"
        );
    }

    let mut m = PoolManager::new(&runner, PoolLimits::default());
    m.limits.max_sockets_per_proxy_chain = 2;
    m.limits.used_idle_socket_timeout = TimeDelta::from_minutes(1);
    // Go asks from 20 goroutines, all of them through the one sequence.
    let pools: Vec<_> = (0..20)
        .map(|_| m.get_socket_pool(&proxy).unwrap())
        .collect();
    for p in &pools {
        assert!(
            Rc::ptr_eq(p, &pools[0])
                && p.max_sockets_per_group.get() == 2
                && p.used_idle_socket_timeout == TimeDelta::from_minutes(1),
            "requests lost the proxy pool or its limits"
        );
    }
    m.close();
}
