/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use std::{
    io,
    ops::Range,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const IO_BUF_SIZE: usize = 16 * 1024;
const RAW_DEFLATE: bool = false;
const MIN_SYNC_FLUSH_SPACE: usize = 8;

pub struct InflateReader<R> {
    inner: R,
    inflate: Option<Box<Inflate>>,
}

struct Inflate {
    state: Decompress,
    input: Box<[u8]>,
    pending: Range<usize>,
    has_output: bool,
    error: Option<io::Error>,
}

pub struct DeflateWriter<W> {
    inner: W,
    deflate: Option<Box<Deflate>>,
}

struct Deflate {
    state: Compress,
    output: Vec<u8>,
    written: usize,
    needs_sync: bool,
}

impl<R> InflateReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            inflate: None,
        }
    }

    pub fn enable(&mut self) {
        self.inflate = Some(Box::new(Inflate {
            state: Decompress::new(RAW_DEFLATE),
            input: vec![0; IO_BUF_SIZE].into_boxed_slice(),
            pending: 0..0,
            has_output: false,
            error: None,
        }));
    }

    pub fn is_active(&self) -> bool {
        self.inflate.is_some()
    }

    pub fn has_buffered_input(&self) -> bool {
        self.inflate.as_deref().is_some_and(|inflate| {
            !inflate.pending.is_empty() || inflate.has_output || inflate.error.is_some()
        })
    }

    pub fn disable(&mut self) {
        self.inflate = None;
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for InflateReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(inflate) = this.inflate.as_deref_mut() else {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        };

        if let Some(err) = inflate.error.take() {
            return Poll::Ready(Err(err));
        }

        loop {
            if !inflate.pending.is_empty() || inflate.has_output {
                let output = buf.initialize_unfilled();
                if output.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let output_len = output.len();
                let input = inflate
                    .input
                    .get(inflate.pending.clone())
                    .unwrap_or_default();
                let (in_before, out_before) = (inflate.state.total_in(), inflate.state.total_out());
                let result = inflate
                    .state
                    .decompress(input, output, FlushDecompress::Sync);
                let consumed = (inflate.state.total_in() - in_before) as usize;
                let produced = (inflate.state.total_out() - out_before) as usize;
                inflate.pending.start += consumed;
                let status = match result {
                    Ok(status) => status,
                    Err(err) => {
                        let err = io::Error::new(io::ErrorKind::InvalidData, err);
                        if produced == 0 {
                            return Poll::Ready(Err(err));
                        }
                        inflate.error = Some(err);
                        inflate.has_output = false;
                        buf.advance(produced);
                        return Poll::Ready(Ok(()));
                    }
                };
                inflate.has_output = produced == output_len;
                buf.advance(produced);
                if produced > 0 || status == Status::StreamEnd {
                    return Poll::Ready(Ok(()));
                } else if consumed == 0 && !inflate.pending.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DEFLATE stream stalled",
                    )));
                }
                continue;
            }

            let mut input = ReadBuf::new(&mut inflate.input);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut input))?;
            let len = input.filled().len();
            if len == 0 {
                return Poll::Ready(Ok(()));
            }
            inflate.pending = 0..len;
        }
    }
}

impl<W> DeflateWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            deflate: None,
        }
    }

    pub fn enable(&mut self, level: Compression) {
        self.deflate = Some(Box::new(Deflate {
            state: Compress::new(level, RAW_DEFLATE),
            output: Vec::with_capacity(IO_BUF_SIZE),
            written: 0,
            needs_sync: false,
        }));
    }

    pub fn disable(&mut self) {
        self.deflate = None;
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: AsyncWrite + Unpin> DeflateWriter<W> {
    fn poll_drain(
        inner: &mut W,
        deflate: &mut Deflate,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while let Some(chunk) = deflate
            .output
            .get(deflate.written..)
            .filter(|chunk| !chunk.is_empty())
        {
            let written = ready!(Pin::new(&mut *inner).poll_write(cx, chunk))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            deflate.written += written;
        }
        deflate.output.clear();
        deflate.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for DeflateWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(deflate) = this.deflate.as_deref_mut() else {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        };
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            if deflate.output.len() == deflate.output.capacity() {
                ready!(Self::poll_drain(&mut this.inner, deflate, cx))?;
            }
            let (in_before, out_before) = (deflate.state.total_in(), deflate.output.len());
            deflate
                .state
                .compress_vec(buf, &mut deflate.output, FlushCompress::None)
                .map_err(io::Error::other)?;
            let consumed = (deflate.state.total_in() - in_before) as usize;
            if consumed > 0 {
                deflate.needs_sync = true;
                return Poll::Ready(Ok(consumed));
            } else if deflate.output.len() == out_before {
                if deflate.output.is_empty() {
                    return Poll::Ready(Err(io::Error::other("DEFLATE stream stalled")));
                }
                ready!(Self::poll_drain(&mut this.inner, deflate, cx))?;
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(deflate) = this.deflate.as_deref_mut() {
            while deflate.needs_sync {
                if deflate.output.capacity() - deflate.output.len() < MIN_SYNC_FLUSH_SPACE {
                    ready!(Self::poll_drain(&mut this.inner, deflate, cx))?;
                }
                deflate
                    .state
                    .compress_vec(&[], &mut deflate.output, FlushCompress::Sync)
                    .map_err(io::Error::other)?;
                deflate.needs_sync = deflate.output.len() == deflate.output.capacity();
            }
            ready!(Self::poll_drain(&mut this.inner, deflate, cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/imap/src/core/compress/tests.rs"]
mod tests;
