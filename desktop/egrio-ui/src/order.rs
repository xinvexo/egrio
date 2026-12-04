//! Items of a keyed list, a table's rows or a grid's tiles, dragged to
//! another place: the move a view reports, the order it makes of the order
//! shown, and where a tile carried over a grid would go.

/// Items dragged to another place of their list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Move {
    /// The keys of the items dragged.
    pub keys: Vec<String>,
    /// The item of the order shown they were dropped before (the item count
    /// for the end).
    pub to: usize,
}

impl Move {
    /// `order` after the move: the items dragged are taken out and put, in
    /// the order they had, before the item that was at `to` (the end when
    /// `to` is past the last item or names an item that moved).
    pub fn reorder(&self, order: &[String]) -> Vec<String> {
        let moving: std::collections::HashSet<&str> =
            self.keys.iter().map(String::as_str).collect();
        let stays = |key: &&String| !moving.contains(key.as_str());
        let mut kept: Vec<String> = order.iter().filter(stays).cloned().collect();
        let at = order
            .get(self.to)
            .filter(stays)
            .and_then(|before| kept.iter().position(|key| key == before))
            // Dropped on a moving item or past the end: after the items
            // before it that stay.
            .unwrap_or_else(|| {
                order[..self.to.min(order.len())]
                    .iter()
                    .filter(stays)
                    .count()
            });
        let taken = order.iter().filter(|key| !stays(key)).cloned();
        kept.splice(at..at, taken.collect::<Vec<_>>());
        kept
    }
}

/// A rectangle of a view, y growing downwards.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl Rect {
    fn right(&self) -> f64 {
        self.x + self.width
    }

    fn bottom(&self) -> f64 {
        self.y + self.height
    }

    /// How far `at` is from the stretch that starts at `start` and is
    /// `length` long: nothing inside it.
    fn away(start: f64, length: f64, at: f64) -> f64 {
        (start - at).max(at - (start + length)).max(0.0)
    }
}

/// Where a tile carried over its grid would go.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Gap {
    /// The tile it would go before (the tile count for the end).
    pub to: usize,
    /// The line that marks the gap: between two tiles of a row, or between
    /// two rows where the grid has one tile to a row.
    pub line: Rect,
}

/// The grid a tile is carried over, as it shows now.
pub struct Grid<'a> {
    /// The tiles that show, each with its place among all the tiles and its
    /// frame, in the order of their places.
    pub shown: &'a [(usize, Rect)],
    /// The space between two tiles, across and down.
    pub spacing: f64,
    /// The leading tiles that keep their places: nothing goes before them.
    pub fixed: usize,
    /// What the line stays within: the part of the grid that shows.
    pub within: Rect,
    /// How thick the line is.
    pub line: f64,
}

impl Grid<'_> {
    /// The gap a tile carried to a point goes into: beside the tile nearest
    /// the point, on the side of its middle the point is on. Tiles of one
    /// row are passed across; a grid with one tile to a row is passed down.
    pub fn gap_at(&self, x: f64, y: f64) -> Option<Gap> {
        let first = self.shown.first()?.1;
        let stacked = self
            .shown
            .iter()
            .all(|(_, frame)| (frame.x - first.x).abs() < 1.0);
        // The nearest row first, then the nearest tile in it.
        let distance = |frame: &Rect| {
            (
                Rect::away(frame.y, frame.height, y),
                Rect::away(frame.x, frame.width, x),
            )
        };
        let (place, frame) = self.shown.iter().min_by(|(_, one), (_, other)| {
            distance(one)
                .partial_cmp(&distance(other))
                .unwrap_or(std::cmp::Ordering::Equal)
        })?;
        let after = if stacked {
            y >= frame.y + frame.height / 2.0
        } else {
            x >= frame.x + frame.width / 2.0
        };
        let to = place + usize::from(after);
        // The side of the nearest tile, or of the last tile that keeps its
        // place where the point is before it.
        let (frame, after) = match self.shown.iter().find(|(place, _)| place + 1 == self.fixed) {
            Some((_, fixed)) if to < self.fixed => (fixed, true),
            _ => (frame, after),
        };
        let between = self.spacing / 2.0 - self.line / 2.0;
        let line = if stacked {
            Rect {
                x: frame.x,
                y: if after {
                    frame.bottom() + between
                } else {
                    frame.y - between - self.line
                },
                width: frame.width,
                height: self.line,
            }
        } else {
            Rect {
                x: if after {
                    frame.right() + between
                } else {
                    frame.x - between - self.line
                },
                y: frame.y,
                width: self.line,
                height: frame.height,
            }
        };
        Some(Gap {
            to: to.max(self.fixed),
            line: self.kept_within(line, stacked),
        })
    }

    /// The line as the grid shows it. Along its length it ends where what
    /// shows does, like the tile it lies beside; a line beyond the grid's
    /// outer tiles, where no gap is, moves to the edge of what shows.
    fn kept_within(&self, line: Rect, stacked: bool) -> Rect {
        let within = &self.within;
        let cut = |start: f64, end: f64, from: f64, to: f64| {
            let cut = start.max(from);
            (cut, end.min(to) - cut)
        };
        let moved = |start: f64, length: f64, from: f64, to: f64| start.min(to - length).max(from);
        if stacked {
            let (x, width) = cut(line.x, line.right(), within.x, within.right());
            let y = moved(line.y, line.height, within.y, within.bottom());
            Rect {
                x,
                y,
                width,
                ..line
            }
        } else {
            let (y, height) = cut(line.y, line.bottom(), within.y, within.bottom());
            let x = moved(line.x, line.width, within.x, within.right());
            Rect {
                x,
                y,
                height,
                ..line
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|key| (*key).into()).collect()
    }

    fn moved(order: &[String], dragged: &[&str], to: usize) -> Vec<String> {
        Move {
            keys: keys(dragged),
            to,
        }
        .reorder(order)
    }

    #[test]
    fn moved_items_land_before_the_item_they_were_dropped_on_in_their_order() {
        let order = keys(&["a", "b", "c", "d", "e"]);
        assert_eq!(moved(&order, &["d"], 1), keys(&["a", "d", "b", "c", "e"]));
        assert_eq!(moved(&order, &["a"], 3), keys(&["b", "c", "a", "d", "e"]));
        assert_eq!(
            moved(&order, &["b"], 5),
            keys(&["a", "c", "d", "e", "b"]),
            "to the end"
        );
        assert_eq!(
            moved(&order, &["e", "b"], 0),
            keys(&["b", "e", "a", "c", "d"]),
            "several keep the order they had"
        );
        assert_eq!(
            moved(&order, &["b", "c"], 2),
            order,
            "dropped on one of the moving items"
        );
    }

    /// Tiles 100 wide and 60 high, 10 apart, `across` to a row, from the
    /// `first`th of them on.
    fn frames(across: usize, first: usize, count: usize) -> Vec<(usize, Rect)> {
        (first..first + count)
            .map(|place| {
                let frame = Rect {
                    x: (place % across) as f64 * 110.0,
                    y: (place / across) as f64 * 70.0,
                    width: 100.0,
                    height: 60.0,
                };
                (place, frame)
            })
            .collect()
    }

    fn grid(shown: &[(usize, Rect)], fixed: usize) -> Grid<'_> {
        Grid {
            shown,
            spacing: 10.0,
            fixed,
            within: Rect {
                x: 0.0,
                y: 0.0,
                width: 320.0,
                height: 200.0,
            },
            line: 2.0,
        }
    }

    fn line(x: f64, y: f64, width: f64, height: f64) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn a_tile_goes_beside_the_tile_under_the_pointer_on_the_side_of_its_middle() {
        // Three to a row: 0 1 2 / 3 4 5 / 6.
        let shown = frames(3, 0, 7);
        let grid = grid(&shown, 0);
        let gap = grid.gap_at(130.0, 30.0).unwrap();
        assert_eq!((gap.to, gap.line), (1, line(104.0, 0.0, 2.0, 60.0)));
        let gap = grid.gap_at(190.0, 30.0).unwrap();
        assert_eq!((gap.to, gap.line), (2, line(214.0, 0.0, 2.0, 60.0)));
        // The same gap from either side of it.
        let gap = grid.gap_at(240.0, 30.0).unwrap();
        assert_eq!((gap.to, gap.line), (2, line(214.0, 0.0, 2.0, 60.0)));
        // Between two rows the nearer one counts, and in the space between
        // two tiles the nearer tile.
        let gap = grid.gap_at(106.0, 67.0).unwrap();
        assert_eq!((gap.to, gap.line), (4, line(104.0, 70.0, 2.0, 60.0)));
    }

    #[test]
    fn a_rows_end_and_the_next_rows_start_are_one_place_marked_where_the_pointer_is() {
        let shown = frames(3, 0, 7);
        let grid = grid(&shown, 0);
        // After the row's last tile there is no gap: the line keeps to the
        // edge of what shows.
        let end = grid.gap_at(300.0, 30.0).unwrap();
        assert_eq!((end.to, end.line), (3, line(318.0, 0.0, 2.0, 60.0)));
        let start = grid.gap_at(10.0, 100.0).unwrap();
        assert_eq!((start.to, start.line), (3, line(0.0, 70.0, 2.0, 60.0)));
        // Past the last tile, in its row and under it.
        for (x, y) in [(250.0, 170.0), (60.0, 199.0), (300.0, 400.0)] {
            let gap = grid.gap_at(x, y).unwrap();
            assert_eq!((gap.to, gap.line), (7, line(104.0, 140.0, 2.0, 60.0)));
        }
    }

    #[test]
    fn a_line_ends_where_what_shows_of_the_tile_beside_it_does() {
        // Scrolled 20 down: the first row shows its lower 40, the fourth
        // its upper 10.
        let shown = frames(3, 0, 12);
        let mut grid = grid(&shown, 0);
        grid.within = line(0.0, 20.0, 320.0, 200.0);
        let gap = grid.gap_at(130.0, 40.0).unwrap();
        assert_eq!((gap.to, gap.line), (1, line(104.0, 20.0, 2.0, 40.0)));
        let gap = grid.gap_at(130.0, 215.0).unwrap();
        assert_eq!((gap.to, gap.line), (10, line(104.0, 210.0, 2.0, 10.0)));

        // Rows that touch, wider than what shows and scrolled sideways.
        let rows = [
            (0, line(-30.0, 0.0, 400.0, 20.0)),
            (1, line(-30.0, 20.0, 400.0, 20.0)),
        ];
        let grid = Grid {
            shown: &rows,
            spacing: 0.0,
            within: line(0.0, 0.0, 320.0, 200.0),
            ..grid
        };
        let gap = grid.gap_at(50.0, 25.0).unwrap();
        assert_eq!((gap.to, gap.line), (1, line(0.0, 19.0, 320.0, 2.0)));
    }

    #[test]
    fn a_grid_with_one_tile_to_a_row_is_passed_down() {
        // A scrolled rail: the tiles from the third on show.
        let shown = frames(1, 2, 3);
        let mut grid = grid(&shown, 0);
        grid.within = line(0.0, 140.0, 100.0, 200.0);
        let gap = grid.gap_at(50.0, 150.0).unwrap();
        assert_eq!((gap.to, gap.line), (2, line(0.0, 140.0, 100.0, 2.0)));
        let gap = grid.gap_at(50.0, 190.0).unwrap();
        assert_eq!((gap.to, gap.line), (3, line(0.0, 204.0, 100.0, 2.0)));
        let gap = grid.gap_at(50.0, 320.0).unwrap();
        assert_eq!((gap.to, gap.line), (5, line(0.0, 338.0, 100.0, 2.0)));
    }

    #[test]
    fn nothing_goes_before_the_tiles_that_keep_their_places() {
        let shown = frames(1, 0, 3);
        let grid = grid(&shown, 1);
        // Over the first tile's upper half: after it all the same.
        let gap = grid.gap_at(50.0, 10.0).unwrap();
        assert_eq!((gap.to, gap.line), (1, line(0.0, 64.0, 100.0, 2.0)));
        let gap = grid.gap_at(50.0, 80.0).unwrap();
        assert_eq!((gap.to, gap.line), (1, line(0.0, 64.0, 100.0, 2.0)));
        let gap = grid.gap_at(50.0, 120.0).unwrap();
        assert_eq!(gap.to, 2);
        assert_eq!(Grid { shown: &[], ..grid }.gap_at(0.0, 0.0), None);
    }
}
