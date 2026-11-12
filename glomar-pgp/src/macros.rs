//! Error construction and boilerplate shorthands.

/// `Error::Message` from a format string.
macro_rules! format_err {
    ($($arg:tt)+) => {
        $crate::errors::Error::Message {
            message: format!($($arg)+),
            backtrace: $crate::errors::backtrace(),
        }
    };
}

/// `Error::Unsupported` from a format string.
macro_rules! unsupported_err {
    ($($arg:tt)+) => {
        $crate::errors::Error::Unsupported {
            message: format!($($arg)+),
            backtrace: $crate::errors::backtrace(),
        }
    };
}

/// Returns `Error::Message` from a format string.
macro_rules! bail {
    ($($arg:tt)+) => {
        return Err(format_err!($($arg)+))
    };
}

/// Returns `Error::Message` unless the condition holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            bail!($($arg)+);
        }
    };
}

/// `Error::Unimplemented` from a format string.
macro_rules! unimplemented_err {
    ($($arg:tt)+) => {
        $crate::errors::Error::Unimplemented {
            message: format!($($arg)+),
            backtrace: $crate::errors::backtrace(),
        }
    };
}

/// A `Debug` impl showing only the type name, for types holding readers,
/// iterators or keys.
macro_rules! opaque_debug {
    ($name:ident<$($p:ident $(: $bound:path)?),+>) => {
        impl<$($p $(: $bound)?),+> std::fmt::Debug for $name<$($p),+> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}
