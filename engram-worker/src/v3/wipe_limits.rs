/// Rows deleted per production alarm while emptying a table. Measured on
/// workerd with 60k indexed rows: 4,096 deletes take about 19 ms (45 ms worst
/// seen), far inside one alarm's limits, and cut a 3-million-row account's
/// wipe from about 12,000 alarms to about 1,100. Each deleted row bills one
/// write at any page size, so this changes the wipe's duration, not its cost.
pub(crate) const DELETE_PAGE: usize = 4096;
