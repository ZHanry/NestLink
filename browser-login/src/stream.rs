//! Ordered record flow control shared with WindowsLogon::pump. Acknowledge
//! each record only after the RDP client has consumed all of it.
use futures::io::{AsyncRead, AsyncWrite};
use js_sys::{Function, Uint8Array};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use wasm_bindgen::JsValue;

const CHUNK: usize = 32 * 1024;
const WINDOW: usize = CHUNK * 16;

#[derive(Default)]
struct Buffers {
    incoming: VecDeque<Vec<u8>>,
    offset: usize,
    buffered: usize,
    sent: usize,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

#[derive(Clone)]
pub struct Stream {
    buffers: Rc<RefCell<Buffers>>,
    emit: Function,
}

impl Stream {
    pub fn new(emit: Function) -> Self {
        Self {
            buffers: Rc::default(),
            emit,
        }
    }

    pub fn receive(&self, data: Vec<u8>) -> bool {
        let mut b = self.buffers.borrow_mut();
        if data.is_empty()
            || data.len() > CHUNK
            || b.buffered + data.len() > WINDOW
            || b.incoming.len() >= 256
        {
            return false;
        }
        b.buffered += data.len();
        b.incoming.push_back(data);
        if let Some(waker) = b.reader.take() {
            waker.wake();
        }
        true
    }

    pub fn ack(&self, n: usize) -> bool {
        let mut b = self.buffers.borrow_mut();
        if n == 0 || n > CHUNK || n > b.sent {
            return false;
        }
        b.sent -= n;
        if let Some(waker) = b.writer.take() {
            waker.wake();
        }
        true
    }

    fn send(&self, kind: &str, value: JsValue) -> io::Result<()> {
        self.emit
            .call2(&JsValue::NULL, &kind.into(), &value)
            .map(|_| ())
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut b = self.buffers.borrow_mut();
        let Some(frame) = b.incoming.front() else {
            b.reader = Some(cx.waker().clone());
            return Poll::Pending;
        };
        let len = frame.len();
        let n = (len - b.offset).min(dst.len());
        dst[..n].copy_from_slice(&frame[b.offset..b.offset + n]);
        b.offset += n;
        if b.offset == len {
            b.incoming.pop_front();
            b.offset = 0;
            b.buffered -= len;
            drop(b);
            self.send("ack", JsValue::from_f64(len as f64))?;
        }
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut b = self.buffers.borrow_mut();
        if b.sent == WINDOW {
            b.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = (WINDOW - b.sent).min(CHUNK).min(src.len());
        b.sent += n;
        drop(b);
        if n > 0 {
            self.send("data", Uint8Array::from(&src[..n]).into())?;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
