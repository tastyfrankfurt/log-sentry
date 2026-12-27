//! What the fuzz targets share: a local HTTP server that answers with
//! whatever the fuzzer chose, so the real clients run without any changes.
#![forbid(unsafe_code)]

use std::{
    future::Future,
    io,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use arbitrary::Arbitrary;
use sentry_core::http::RetryPolicy;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    runtime::Runtime,
};

/// Far longer than any answer takes, so reaching it means something hangs.
pub const TIMEOUT: Duration = Duration::from_secs(20);

/// No second try, because even a wait of zero costs a whole millisecond.
pub const RETRY: RetryPolicy = RetryPolicy {
    attempts: 1,
    backoff_start: Duration::ZERO,
    backoff_max: Duration::ZERO,
};

#[derive(Debug, Clone, Copy, Arbitrary)]
pub enum Status {
    Ok,
    BadRequest,
    NotFound,
    TooManyRequests,
    ServerError,
}

impl Status {
    fn line(self) -> &'static str {
        match self {
            Self::Ok => "200 OK",
            Self::BadRequest => "400 Bad Request",
            Self::NotFound => "404 Not Found",
            Self::TooManyRequests => "429 Too Many Requests",
            Self::ServerError => "500 Internal Server Error",
        }
    }
}

/// An answer, sent as one HTTP chunk for each part of the body.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: Status,
    pub chunks: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub struct Request {
    pub body: Vec<u8>,
}

type Handler = Box<dyn FnMut(&Request) -> Reply + Send>;

/// The server, and the runtime that both it and the code under test use.
pub struct Harness {
    runtime: Runtime,
    handler: Arc<Mutex<Option<Handler>>>,
    pub url: String,
}

impl Harness {
    pub fn start() -> io::Result<Self> {
        // Formats every log line, but does not show it.
        tracing_subscriber::fmt()
            .with_max_level(tracing_subscriber::filter::LevelFilter::INFO)
            .with_writer(io::sink)
            .init();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0"))?;
        let url = format!("http://{}", listener.local_addr()?);
        let handler = Arc::new(Mutex::new(None));
        let shared = Arc::clone(&handler);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, Arc::clone(&shared)));
            }
        });
        Ok(Self {
            runtime,
            handler,
            url,
        })
    }

    /// Runs `future` while `handler` answers the requests it makes.
    pub fn run<T>(
        &self,
        handler: impl FnMut(&Request) -> Reply + Send + 'static,
        future: impl Future<Output = T>,
    ) -> T {
        *lock(&self.handler) = Some(Box::new(handler));
        self.runtime.block_on(future)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn serve(stream: TcpStream, handler: Arc<Mutex<Option<Handler>>>) -> io::Result<()> {
    // Without this, each answer waits for a delayed acknowledgement.
    stream.set_nodelay(true)?;
    let mut stream = BufReader::new(stream);
    while let Some(request) = read_request(&mut stream).await? {
        let reply = lock(&handler).as_mut().map(|handler| handler(&request));
        let Some(reply) = reply else {
            return Ok(());
        };
        let head = format!(
            "HTTP/1.1 {}\r\ntransfer-encoding: chunked\r\n\r\n",
            reply.status.line()
        );
        stream.write_all(head.as_bytes()).await?;
        // An empty chunk would end the body.
        for chunk in reply.chunks.iter().filter(|chunk| !chunk.is_empty()) {
            let size = format!("{:x}\r\n", chunk.len());
            stream
                .write_all(&[size.as_bytes(), chunk, b"\r\n"].concat())
                .await?;
            // Lets the client read this chunk before the next one arrives.
            tokio::task::yield_now().await;
        }
        stream.write_all(b"0\r\n\r\n").await?;
    }
    Ok(())
}

/// Reads a request from the code under test, or `None` once it hangs up.
async fn read_request(stream: &mut BufReader<TcpStream>) -> io::Result<Option<Request>> {
    let mut line = String::new();
    if stream.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let mut length = 0;
    loop {
        line.clear();
        stream.read_line(&mut line).await?;
        let Some((name, value)) = line.split_once(':') else {
            break;
        };
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().map_err(io::Error::other)?;
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    Ok(Some(Request { body }))
}

/// The SQL without its string literals, or `None` if one does not end.
pub fn without_literals(sql: &str) -> Option<String> {
    let mut rest = String::new();
    let mut characters = sql.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '\'' {
            rest.push(character);
            continue;
        }
        // Only a literal that starts with E has escapes with a backslash.
        let escapes = rest.ends_with('E');
        loop {
            match characters.next()? {
                '\\' if escapes => {
                    characters.next()?;
                }
                '\'' if characters.peek() == Some(&'\'') => {
                    characters.next();
                }
                '\'' => break,
                _ => {}
            }
        }
        rest.push(' ');
    }
    Some(rest)
}
