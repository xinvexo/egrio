//! The logs page: the backend's recent records as one text, newest at the
//! bottom, all of them or one level, following new records while it is
//! scrolled to its end. A record is a line of its time, level and whole
//! message; where it was logged from stays in the log file.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use egrio_desktop::logging::{LogRecord, LogRecordLevel};

use crate::format;
use crate::msg::{LogsMsg, Msg};
use crate::node::{
    badge, button, card, log, placeholder, row, segmented, spacer, ButtonStyle, Icon, LogLine,
    Node, Tone,
};
use crate::state::State;

/// Records the page keeps, as many as the backend's history holds.
const KEPT: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFilter {
    #[default]
    All,
    Info,
    Warn,
    Error,
}

impl LogFilter {
    const ALL: [LogFilter; 4] = [
        LogFilter::All,
        LogFilter::Info,
        LogFilter::Warn,
        LogFilter::Error,
    ];

    fn admits(self, level: LogRecordLevel) -> bool {
        match self {
            LogFilter::All => true,
            LogFilter::Info => level == LogRecordLevel::Info,
            LogFilter::Warn => level == LogRecordLevel::Warn,
            LogFilter::Error => level == LogRecordLevel::Error,
        }
    }
}

/// The lines built for a revision of the records and a filter.
#[derive(Debug)]
struct LinesMemo {
    revision: u64,
    filter: LogFilter,
    /// Last record sequence already reflected in `lines`.
    last_seq: Option<u64>,
    lines: Rc<Vec<LogLine>>,
}

/// The records the page has read, oldest first, and the lines built from
/// them for the last render.
#[derive(Debug, Default)]
pub struct LogsView {
    records: VecDeque<LogRecord>,
    /// The last record read, shown or cleared since: reading goes on after it.
    read_through: Option<u64>,
    /// The sequence cleared through, preserved across window close/reopen.
    cleared_through: Option<u64>,
    /// Advances whenever the records change.
    revision: u64,
    memo: RefCell<Option<LinesMemo>>,
}

impl LogsView {
    /// Gives back the lines built for the last render; the next builds them.
    pub fn forget_lines(&mut self) {
        *self.memo.get_mut() = None;
    }

    /// Releases the buffered log records and rendered lines while the main
    /// window is closed; reopening the logs page reads from the backend
    /// history again after any explicit clear.
    pub fn release(&mut self) {
        self.records = VecDeque::new();
        self.read_through = self.cleared_through;
        *self.memo.get_mut() = None;
        self.revision += 1;
    }

    #[cfg(test)]
    pub(crate) fn buffered_len(&self) -> usize {
        self.records.len()
    }

    /// The last record read, after which the next read continues.
    pub fn last_seq(&self) -> Option<u64> {
        self.read_through
    }

    /// Absorbs new records and reports whether any arrived.
    pub fn absorb(&mut self, records: Vec<LogRecord>) -> bool {
        let Some(last) = records.last().map(|record| record.seq) else {
            return false;
        };
        self.read_through = Some(last);
        self.records.extend(records);
        while self.records.len() > KEPT {
            self.records.pop_front();
        }
        self.revision += 1;
        true
    }

    /// Forgets the records read so far; reading goes on after the last one.
    pub fn clear(&mut self) {
        self.records = VecDeque::new();
        self.cleared_through = self.read_through;
        *self.memo.get_mut() = None;
        self.revision += 1;
    }

    fn lines(&self, filter: LogFilter) -> Rc<Vec<LogLine>> {
        let mut memo = self.memo.borrow_mut();
        let current_last = self.records.back().map(|record| record.seq);
        if let Some(cached) = memo.as_mut() {
            if cached.revision == self.revision && cached.filter == filter {
                return cached.lines.clone();
            }
            if cached.filter == filter
                && cached
                    .last_seq
                    .is_some_and(|prev| current_last.is_none_or(|last| last >= prev))
            {
                let prev_last = cached.last_seq.unwrap();
                let drop_count = self.records.front().map_or(cached.lines.len(), |first| {
                    cached.lines.partition_point(|line| line.seq < first.seq)
                });
                let start = self
                    .records
                    .partition_point(|record| record.seq <= prev_last);
                let mut added = self
                    .records
                    .iter()
                    .skip(start)
                    .filter(|record| filter.admits(record.level))
                    .peekable();
                if drop_count == 0 && added.peek().is_none() {
                    cached.revision = self.revision;
                    cached.last_seq = current_last;
                    return cached.lines.clone();
                }
                let kept = cached.lines.len() - drop_count;
                let mut next = Vec::with_capacity(kept + (self.records.len() - start));
                next.extend_from_slice(&cached.lines[drop_count..]);
                next.extend(added.map(record_line));
                let lines = Rc::new(next);
                cached.revision = self.revision;
                cached.last_seq = current_last;
                cached.lines = lines.clone();
                return lines;
            }
        }
        let lines: Rc<Vec<LogLine>> = Rc::new(
            self.records
                .iter()
                .filter(|record| filter.admits(record.level))
                .map(record_line)
                .collect(),
        );
        *memo = Some(LinesMemo {
            revision: self.revision,
            filter,
            last_seq: current_last,
            lines: lines.clone(),
        });
        lines
    }
}

fn level_label(level: LogRecordLevel) -> (&'static str, Tone) {
    match level {
        LogRecordLevel::Trace => ("TRACE", Tone::Faint),
        LogRecordLevel::Debug => ("DEBUG", Tone::Muted),
        LogRecordLevel::Info => ("INFO", Tone::Accent),
        LogRecordLevel::Warn => ("WARN", Tone::Warning),
        LogRecordLevel::Error => ("ERROR", Tone::Danger),
    }
}

fn record_line(record: &LogRecord) -> LogLine {
    let (level, tone) = level_label(record.level);
    LogLine::new(
        record.seq,
        &format::time_of_day((record.at / 1000) as i64),
        level,
        tone,
        &record.message,
    )
}

pub fn view(state: &State) -> Node {
    let text = state.text();
    let filter = state.log_filter;
    let lines = state.logs.lines(filter);
    let total = state.logs.records.len();
    let count = if filter == LogFilter::All {
        total.to_string()
    } else {
        format!("{}/{total}", lines.len())
    };
    let labels = [
        text.logs_all(),
        text.logs_info(),
        text.logs_warn(),
        text.logs_error(),
    ];
    let header = row(
        12.0,
        vec![
            segmented(
                labels.into_iter().map(String::from).collect(),
                LogFilter::ALL
                    .iter()
                    .position(|candidate| *candidate == filter),
                true,
                |index| Msg::Logs(LogsMsg::Filter(LogFilter::ALL[index])),
            ),
            badge(count, Tone::Muted),
            spacer(),
            button(text.logs_clear(), ButtonStyle::Plain)
                .icon(Icon::Clear)
                .enabled(total > 0)
                .on_press(Msg::Logs(LogsMsg::Clear)),
        ],
    );
    let content = if !lines.is_empty() {
        log(filter as u32, lines)
    } else if total == 0 {
        placeholder(text.logs_empty(), None)
    } else {
        placeholder(text.logs_empty_filtered(), None)
    };
    card(vec![header, content.grow()]).grow()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(seq: u64, level: LogRecordLevel) -> LogRecord {
        LogRecord {
            seq,
            at: 0,
            level,
            target: "egrio".into(),
            message: format!("record {seq}"),
        }
    }

    #[test]
    fn the_page_keeps_the_newest_records_and_reads_on_after_a_clear() {
        let mut logs = LogsView::default();
        logs.absorb(
            (0..KEPT as u64 + 3)
                .map(|seq| record(seq, LogRecordLevel::Info))
                .collect(),
        );
        assert_eq!(logs.records.len(), KEPT);
        assert_eq!(logs.records.front().map(|record| record.seq), Some(3));
        logs.clear();
        assert_eq!(logs.lines(LogFilter::All).len(), 0);
        assert_eq!(
            logs.last_seq(),
            Some(KEPT as u64 + 2),
            "reading goes on after the cleared records"
        );
    }

    #[test]
    fn a_level_filter_shows_that_level_only_and_lines_are_reused() {
        let mut logs = LogsView::default();
        logs.absorb(vec![
            record(0, LogRecordLevel::Info),
            record(1, LogRecordLevel::Warn),
            record(2, LogRecordLevel::Error),
        ]);
        let warnings = logs.lines(LogFilter::Warn);
        assert_eq!(
            warnings.iter().map(|line| line.seq).collect::<Vec<_>>(),
            [1]
        );
        assert!(
            Rc::ptr_eq(&warnings, &logs.lines(LogFilter::Warn)),
            "unchanged lines are not rebuilt"
        );
        // Records excluded by the active filter keep the same built lines.
        assert!(logs.absorb(vec![record(3, LogRecordLevel::Info)]));
        assert!(
            Rc::ptr_eq(&warnings, &logs.lines(LogFilter::Warn)),
            "filtered-out arrivals do not rebuild the shown lines"
        );
        // Incremental append and head drop stay exact.
        assert!(logs.absorb(vec![record(4, LogRecordLevel::Warn)]));
        assert_eq!(
            logs.lines(LogFilter::Warn)
                .iter()
                .map(|line| line.seq)
                .collect::<Vec<_>>(),
            [1, 4]
        );
        assert_eq!(logs.lines(LogFilter::All).len(), 5);
    }

    #[test]
    fn incremental_lines_drop_oldest_records_past_capacity() {
        let mut logs = LogsView::default();
        assert!(!logs.absorb(Vec::new()));
        assert!(logs.absorb(
            (0..KEPT as u64)
                .map(|seq| record(seq, LogRecordLevel::Info))
                .collect(),
        ));
        let full = logs.lines(LogFilter::All);
        assert_eq!(full.len(), KEPT);
        assert!(logs.absorb(vec![
            record(KEPT as u64, LogRecordLevel::Info),
            record(KEPT as u64 + 1, LogRecordLevel::Warn),
        ]));
        let advanced = logs.lines(LogFilter::All);
        assert_eq!(advanced.len(), KEPT);
        assert_eq!(advanced.first().map(|line| line.seq), Some(2));
        assert_eq!(advanced.last().map(|line| line.seq), Some(KEPT as u64 + 1));
    }
}
