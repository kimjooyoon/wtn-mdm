use std::{
    cell::Cell,
    io::{ErrorKind, Read, Result, Write},
    net::TcpStream,
    os::unix::net::UnixStream,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct Budget<T> {
    socket: T,
    left: Cell<Duration>,
}

impl<T> Budget<T> {
    pub fn new(socket: T, seconds: u64) -> Self {
        Self {
            socket,
            left: Cell::new(Duration::from_secs(seconds)),
        }
    }

    fn run<R>(&self, op: impl FnOnce(&T, Duration) -> Result<R>) -> Result<R> {
        let left = self.left.get();
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        let start = Instant::now();
        let result = op(&self.socket, left);
        let remaining = left.saturating_sub(start.elapsed());
        self.left.set(remaining);
        result
    }
}

macro_rules! socket_io {
    ($held:ty, $socket:ty) => {
        impl Read for &Budget<$held> {
            fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
                self.run(|socket, left| {
                    let mut socket: &$socket = socket;
                    socket.set_read_timeout(Some(left))?;
                    socket.read(buf)
                })
            }
        }

        impl Write for &Budget<$held> {
            fn write(&mut self, buf: &[u8]) -> Result<usize> {
                self.run(|socket, left| {
                    let mut socket: &$socket = socket;
                    socket.set_write_timeout(Some(left))?;
                    socket.write(buf)
                })
            }

            fn flush(&mut self) -> Result<()> {
                self.run(|socket, _| {
                    let mut socket: &$socket = socket;
                    socket.flush()
                })
            }
        }
    };
}

socket_io!(UnixStream, UnixStream);
socket_io!(Arc<TcpStream>, TcpStream);

#[test]
fn read_and_write_share_one_nonrenewable_budget() -> Result<()> {
    let (socket, mut peer) = UnixStream::pair()?;
    let budget = Budget::new(socket, 5);
    peer.write_all(b"ab")?;
    let mut buf = [0];
    (&budget).read_exact(&mut buf)?;
    assert_eq!(buf, *b"a");
    let left = budget.left.get();
    (&budget).write_all(b"c")?;
    assert!(budget.left.get() <= left);
    peer.read_exact(&mut buf)?;
    assert_eq!(buf, *b"c");
    budget.left.set(Duration::ZERO);
    assert_eq!(
        (&budget).read_exact(&mut buf).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    assert_eq!(
        (&budget).write_all(b"d").unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    (&budget.socket).read_exact(&mut buf)?;
    assert_eq!(buf, *b"b");
    Ok(())
}

#[test]
fn elapsed_budget_stays_exhausted() {
    let budget = Budget::new((), 1);
    budget.left.set(Duration::from_nanos(1));
    let result = budget.run(|_, _| {
        std::thread::sleep(Duration::from_millis(1));
        Ok(())
    });
    assert!(result.is_ok());
    assert_eq!(budget.left.get(), Duration::ZERO);
    assert!(budget.run::<()>(|_, _| unreachable!()).is_err());
}

#[test]
fn tcp_timeout_uses_the_remaining_budget() -> Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let _peer = TcpStream::connect(listener.local_addr()?)?;
    let socket = Budget::new(Arc::new(listener.accept()?.0), 8);
    socket.left.set(Duration::from_millis(20));
    let mut buf = [0];
    let err = (&socket).read_exact(&mut buf).unwrap_err();
    assert!(matches!(
        err.kind(),
        ErrorKind::TimedOut | ErrorKind::WouldBlock
    ));
    assert!(socket.socket.read_timeout()?.unwrap() <= Duration::from_millis(100));
    Ok(())
}
