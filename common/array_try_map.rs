//! Replicates `array::try_map` that is currently unstable. The module should be
//! removed once the function becomes stable.

/// Replicates `array::try_map` that is not stable yet
pub fn array_try_map<T, U, E, const N: usize>(
    array: [T; N],
    mut f: impl FnMut(T) -> Result<U, E>,
) -> Result<[U; N], E> {
    let mut error = None;
    let array = array.map(|x| match f(x) {
        Ok(u) => Some(u),
        Err(err) => {
            error = Some(err);
            None
        }
    });
    if let Some(error) = error {
        return Err(error);
    }
    // unwrap usage: `None` means that `f` returned an error, but we have checked that no error
    // was returned.
    Ok(array.map(Option::unwrap))
}
