//! Reverse DNS cannot be interrupted inside GetNameInfoW. Only the four
//! process-wide workers can block there. No scan or UI thread joins them.
use crate::{scan::Event, windows_net};
use std::{
    net::Ipv4Addr,
    sync::{
        Arc, LazyLock, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

type Reply = (usize, Option<String>);

struct Lookup {
    index: usize,
    ip: Ipv4Addr,
    deadline: Instant,
    reply: Weak<Sender<Reply>>,
}

static QUEUE: LazyLock<SyncSender<Lookup>> = LazyLock::new(|| {
    let (tx, rx) = mpsc::sync_channel::<Lookup>(256);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..4 {
        let rx = rx.clone();
        thread::spawn(move || {
            loop {
                let request = rx.lock().unwrap().recv();
                let Ok(task) = request else { break };
                if task.reply.strong_count() == 0 {
                    continue;
                }
                let name = (Instant::now() < task.deadline)
                    .then(|| windows_net::hostname(task.ip))
                    .filter(|_| Instant::now() <= task.deadline);
                if let Some(tx) = task.reply.upgrade() {
                    let _ = tx.send((task.index, name));
                }
            }
        });
    }
    tx
});

pub struct Names {
    tx: Arc<Sender<Reply>>,
    rx: Receiver<Reply>,
    deadline: Instant,
    pending: usize,
    skipped: usize,
}

impl Names {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx: Arc::new(tx),
            rx,
            deadline: Instant::now(),
            pending: 0,
            skipped: 0,
        }
    }

    pub fn enqueue(&mut self, offset: usize, ips: &[Ipv4Addr]) {
        self.deadline = Instant::now() + Duration::from_secs(10);
        for (i, &ip) in ips.iter().enumerate() {
            let task = Lookup {
                index: offset + i,
                ip,
                deadline: self.deadline,
                reply: Arc::downgrade(&self.tx),
            };
            if QUEUE.try_send(task).is_ok() {
                self.pending += 1;
            } else {
                self.skipped += 1;
            }
        }
    }

    fn receive(&mut self, (index, name): Reply, send: &mut impl FnMut(Event)) {
        self.pending -= 1;
        match name {
            Some(name) if !name.is_empty() => send(Event::Name(index, name)),
            None => self.skipped += 1,
            _ => {}
        }
    }

    pub fn drain(&mut self, send: &mut impl FnMut(Event)) {
        while let Ok(reply) = self.rx.try_recv() {
            self.receive(reply, send);
        }
    }

    pub fn finish(mut self, stop: &AtomicBool, send: &mut impl FnMut(Event)) {
        self.drain(send);
        if self.pending > 0 && !stop.load(Ordering::Relaxed) {
            send(Event::Progress("Определение имён хостов".into(), 1.));
        }
        while self.pending > 0 && !stop.load(Ordering::Relaxed) {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if let Ok(reply) = self.rx.recv_timeout(left.min(Duration::from_millis(40))) {
                self.receive(reply, send);
            }
        }
        let missing = self.pending + self.skipped;
        if missing > 0 {
            send(Event::Message(
                format!("Не завершено запросов имён: {missing}. Данные TCP сохранены."),
                false,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stalled_lookup_does_not_hold_up_stop_or_deadline() {
        for cancel in [true, false] {
            let mut names = Names::new();
            let late = Arc::downgrade(&names.tx);
            names.pending = 1;
            names.deadline = Instant::now()
                + if cancel {
                    Duration::from_secs(10)
                } else {
                    Duration::from_millis(20)
                };
            let start = Instant::now();
            let mut warned = false;
            names.finish(&AtomicBool::new(cancel), &mut |e| {
                warned |= matches!(e, Event::Message(_, false))
            });
            assert!(start.elapsed() < Duration::from_secs(1));
            assert!(warned);
            assert!(late.upgrade().is_none());
        }
    }
}
