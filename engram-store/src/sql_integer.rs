use rusqlite::{Error, Result, Row};

pub(super) fn sql_u64<T: TryInto<i64>>(value: T) -> Result<i64>
where
    T::Error: std::error::Error + Send + Sync + 'static,
{
    value
        .try_into()
        .map_err(|error| Error::ToSqlConversionFailure(Box::new(error)))
}

pub(super) fn get_unsigned<T: TryFrom<i64>>(row: &Row<'_>, index: usize) -> Result<T> {
    let value = row.get::<_, i64>(index)?;
    T::try_from(value).map_err(|_| Error::IntegralValueOutOfRange(index, value))
}

pub(super) fn get_optional_unsigned<T: TryFrom<i64>>(
    row: &Row<'_>,
    index: usize,
) -> Result<Option<T>> {
    row.get::<_, Option<i64>>(index)?
        .map(|value| T::try_from(value).map_err(|_| Error::IntegralValueOutOfRange(index, value)))
        .transpose()
}
