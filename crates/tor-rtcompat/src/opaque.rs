//! Declare a macro for making opaque runtime wrappers.
#![allow(unused)] // Can be unused if no runtimes are declared.

use derive_deftly::define_derive_deftly;

define_derive_deftly! {
    /// Implement delegating implementations of the runtime traits for a type $t
    /// whose member $r implements Runtime.  Used to hide the details of the
    /// implementation of $t.
    OpaqueRuntime for struct, expect items, beta_deftly:

    ${define TR { $crate::traits }}
    ${define UNIX_SOCKET_ADDR { tor_general_addr::unix::SocketAddr }}

    ${define MTY $( $loop_exactly_1 $ftype )}
    ${define MEMBER $( $loop_exactly_1 $fname )}

    ${impl futures::task::Spawn} {
        // `track_caller` required for tokio-console
        #[inline]
        #[track_caller]
        fn spawn_obj(&self, future: futures::future::FutureObj<'static, ()>) -> Result<(), futures::task::SpawnError> {
            self.$MEMBER.spawn_obj(future)
        }
    }

    ${impl $TR::Blocking} {
        type ThreadHandle<T: Send + 'static> = <$MTY as $TR::Blocking>::ThreadHandle<T>;

        // `track_caller` required for tokio-console
        #[inline]
        #[track_caller]
        fn spawn_blocking<F, T>(&self, f: F) -> <$MTY as $TR::Blocking>::ThreadHandle<T>
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static,
        {
            self.$MEMBER.spawn_blocking(f)
        }

        // `track_caller` required for tokio-console
        #[inline]
        #[track_caller]
        fn reenter_block_on<F>(&self, future: F) -> F::Output
        where
            F: futures::Future,
            F::Output: Send + 'static
        {
            self.$MEMBER.reenter_block_on(future)
        }
    }

    ${impl $TR::ToplevelBlockOn} {
        // `track_caller` required for tokio-console
        #[inline]
        #[track_caller]
        fn block_on<F: futures::Future>(&self, future: F) -> F::Output {
            self.$MEMBER.block_on(future)
        }

    }

    ${impl $TR::SleepProvider} {
        type SleepFuture = <$MTY as $TR::SleepProvider>::SleepFuture;
        #[inline]
        fn sleep(&self, duration: std::time::Duration) -> Self::SleepFuture {
            self.$MEMBER.sleep(duration)
        }
    }

    ${impl $crate::CoarseTimeProvider} {
        #[inline]
        fn now_coarse(&self) -> $crate::CoarseInstant {
            self.$MEMBER.now_coarse()
        }
    }

    #[async_trait::async_trait]
    ${impl $TR::NetStreamProvider<std::net::SocketAddr>} {
        type Stream = <$MTY as $TR::NetStreamProvider>::Stream;
        type Listener = <$MTY as $TR::NetStreamProvider>::Listener;
        type ConnectOptions = <$MTY as $TR::NetStreamProvider>::ConnectOptions;
        type ListenOptions = <$MTY as $TR::NetStreamProvider>::ListenOptions;
        #[inline]
        #[tracing::instrument(skip_all, level = "trace")]
        async fn connect(
            &self,
            addr: &std::net::SocketAddr,
            options: &Self::ConnectOptions,
        ) -> std::io::Result<Self::Stream> {
            self.$MEMBER.connect(addr, options).await
        }
        #[inline]
        async fn listen(
            &self,
            addr: &std::net::SocketAddr,
            options: &Self::ListenOptions,
        ) -> std::io::Result<Self::Listener> {
            self.$MEMBER.listen(addr, options).await
        }
    }
    #[async_trait::async_trait]
    ${impl $TR::NetStreamProvider<$UNIX_SOCKET_ADDR>} {
        type Stream = <$MTY as $TR::NetStreamProvider<$UNIX_SOCKET_ADDR>>::Stream;
        type Listener = <$MTY as $TR::NetStreamProvider<$UNIX_SOCKET_ADDR>>::Listener;
        type ConnectOptions = <$MTY as $TR::NetStreamProvider<$UNIX_SOCKET_ADDR>>::ConnectOptions;
        type ListenOptions = <$MTY as $TR::NetStreamProvider<$UNIX_SOCKET_ADDR>>::ListenOptions;
        #[inline]
        #[tracing::instrument(skip_all, level = "trace")]
        async fn connect(
            &self,
            addr: &$UNIX_SOCKET_ADDR,
            options: &Self::ConnectOptions,
        ) -> std::io::Result<Self::Stream> {
            self.$MEMBER.connect(addr, options).await
        }
        #[inline]
        async fn listen(
            &self,
            addr: &$UNIX_SOCKET_ADDR,
            options: &Self::ListenOptions,
        ) -> std::io::Result<Self::Listener> {
            self.$MEMBER.listen(addr, options).await
        }
    }

    ${impl<S, $tgens> $TR::TlsProvider<S> for $ttype
    where S: futures::AsyncRead + futures::AsyncWrite + $TR::StreamOps + Unpin + Send + 'static,
          $twheres
    }
    {
        type Connector = <$MTY as $TR::TlsProvider<S>>::Connector;
        type TlsStream = <$MTY as $TR::TlsProvider<S>>::TlsStream;
        type Acceptor = <$MTY as $TR::TlsProvider<S>>::Acceptor;
        type TlsServerStream = <$MTY as $TR::TlsProvider<S>>::TlsServerStream;

        #[inline]
        fn tls_connector(&self) -> Self::Connector {
            self.$MEMBER.tls_connector()
        }
        #[inline]
        fn tls_acceptor(&self, settings: $TR::TlsAcceptorSettings) -> std::io::Result<Self::Acceptor> {
           <$MTY as $TR::TlsProvider<S>>::tls_acceptor(&self.$MEMBER, settings)
        }
        #[inline]
        fn supports_keying_material_export(&self) -> bool {
            <$MTY as $TR::TlsProvider<S>>::supports_keying_material_export(&self.$MEMBER)
        }
    }

    #[async_trait::async_trait]
    ${impl $TR::UdpProvider} {
        type UdpSocket = <$MTY as $TR::UdpProvider>::UdpSocket;

        #[inline]
        async fn bind(&self, addr: &std::net::SocketAddr) -> std::io::Result<Self::UdpSocket> {
            self.$MEMBER.bind(addr).await
        }
    }

    ${impl $TR::JoinSetProvider} {
        type JoinSet<T: Send + Sync + 'static> = <$MTY as $TR::JoinSetProvider>::JoinSet<T>;

        fn new_join_set<T>(&self) -> Self::JoinSet<T>
        where T: Send + Sync + 'static {
            self.$MEMBER.new_join_set::<T>()
        }
    }

    ${impl std::fmt::Debug} {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct(stringify!($ttype)).finish_non_exhaustive()
        }
    }

    // This boilerplate will fail unless $ttype implements Runtime.
    #[allow(unused)]
    const _ : () = {
        fn assert_runtime<R: $crate::Runtime>() {}
        fn check<$tgens>() where $twheres {
            assert_runtime::<$ttype>();
        }
    };
}
