//! rPGP's `bitfields`-generated types, without the proc macro.

/// A newtype over `$int` with rPGP's bitfield accessors. Each field lists
/// its offset and width from the least significant bit, an optional
/// default, and the names of its constants and setters.
macro_rules! bitfield {
    (
        $(#[$meta:meta])*
        pub struct $name:ident($int:ty) {
            $(
                $(#[$fmeta:meta])*
                $field:ident: $kind:ident [$offset:literal, $bits:literal] $(= $default:literal)?
                    => $offset_const:ident, $bits_const:ident, $set:ident, $checked_set:ident;
            )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name($int);

        impl $name {
            $(
                #[doc = concat!("The offset of `", stringify!($field), "`.")]
                pub const $offset_const: u32 = $offset;
                #[doc = concat!("The width of `", stringify!($field), "`.")]
                pub const $bits_const: u32 = $bits;
            )+

            const fn mask(offset: u32, bits: u32) -> $int {
                <$int>::MAX.wrapping_shr(<$int>::BITS.wrapping_sub(bits)).wrapping_shl(offset)
            }

            /// The defaults.
            #[must_use]
            pub const fn new() -> Self {
                Self::from_bits_with_defaults(0)
            }

            /// All zero.
            #[must_use]
            pub const fn new_without_defaults() -> Self {
                Self(0)
            }

            /// The value `bits`.
            #[must_use]
            pub const fn from_bits(bits: $int) -> Self {
                Self(bits)
            }

            /// The value `bits` with the defaulted fields set.
            #[must_use]
            #[allow(unused_mut, reason = "not every bitfield has defaults")]
            pub const fn from_bits_with_defaults(bits: $int) -> Self {
                let mut this = Self(bits);
                $($(
                    this.$set($default);
                )?)+
                this
            }

            /// The raw value.
            #[must_use]
            pub const fn into_bits(self) -> $int {
                self.0
            }

            /// Sets the raw value.
            pub const fn set_bits(&mut self, bits: $int) {
                self.0 = bits;
            }

            /// Sets the raw value, then the defaults.
            pub const fn set_bits_with_defaults(&mut self, bits: $int) {
                *self = Self::from_bits_with_defaults(bits);
            }

            /// Clears every bit.
            pub const fn clear_bits(&mut self) {
                self.0 = 0;
            }

            /// Clears every bit but the defaults.
            pub const fn clear_bits_with_defaults(&mut self) {
                *self = Self::new();
            }

            $(
                $crate::bitfield::bitfield!(@field $int, $(#[$fmeta])* $field: $kind, $offset, $bits, $set, $checked_set);
            )+
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl From<$int> for $name {
            fn from(bits: $int) -> Self {
                Self(bits)
            }
        }

        impl From<$name> for $int {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name))$(.field(stringify!($field), &self.$field()))+.finish()
            }
        }
    };
    (@field $int:ty, $(#[$fmeta:meta])* $field:ident: bool, $offset:literal, $bits:literal, $set:ident, $checked_set:ident) => {
        $(#[$fmeta])*
        #[must_use]
        pub const fn $field(&self) -> bool {
            self.0 & Self::mask($offset, $bits) != 0
        }

        #[doc = concat!("Sets `", stringify!($field), "`.")]
        pub const fn $set(&mut self, value: bool) {
            let mask = Self::mask($offset, $bits);
            self.0 = (self.0 & !mask) | if value { mask } else { 0 };
        }

        #[doc = concat!("Sets `", stringify!($field), "`.")]
        ///
        /// # Errors
        ///
        /// Never: a flag always fits.
        pub const fn $checked_set(&mut self, value: bool) -> Result<(), &'static str> {
            self.$set(value);
            Ok(())
        }
    };
    (@field $int:ty, $(#[$fmeta:meta])* $field:ident: int, $offset:literal, $bits:literal, $set:ident, $checked_set:ident) => {
        $(#[$fmeta])*
        #[must_use]
        pub const fn $field(&self) -> $int {
            (self.0 & Self::mask($offset, $bits)).wrapping_shr($offset)
        }

        #[doc = concat!("Sets `", stringify!($field), "`, truncated to its width.")]
        pub const fn $set(&mut self, value: $int) {
            let mask = Self::mask($offset, $bits);
            self.0 = (self.0 & !mask) | (value.wrapping_shl($offset) & mask);
        }

        #[doc = concat!("Sets `", stringify!($field), "`.")]
        ///
        /// # Errors
        ///
        /// If `value` is wider than the field.
        pub const fn $checked_set(&mut self, value: $int) -> Result<(), &'static str> {
            if value > Self::mask(0, $bits) {
                return Err("value too wide for the field");
            }
            self.$set(value);
            Ok(())
        }
    };
}

/// rPGP's by-value builder of a [`bitfield!`] type.
macro_rules! bitfield_builder {
    (
        $(#[$meta:meta])*
        pub struct $builder:ident for $name:ident {
            $($set:ident, $checked_set:ident => $with:ident, $checked_with:ident;)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $builder($name);

        impl $builder {
            /// Starts from the defaults.
            #[must_use]
            pub const fn new() -> Self {
                Self($name::new())
            }

            /// Starts from zero.
            #[must_use]
            pub const fn new_without_defaults() -> Self {
                Self($name::new_without_defaults())
            }

            /// The value built.
            #[must_use]
            pub const fn build(self) -> $name {
                self.0
            }

            $(
                #[doc = concat!("With [`", stringify!($name), "::", stringify!($set), "`].")]
                #[must_use]
                pub const fn $with(mut self, value: bool) -> Self {
                    self.0.$set(value);
                    self
                }

                #[doc = concat!("With [`", stringify!($name), "::", stringify!($checked_set), "`].")]
                ///
                /// # Errors
                ///
                /// Never: a flag always fits.
                pub const fn $checked_with(mut self, value: bool) -> Result<Self, &'static str> {
                    match self.0.$checked_set(value) {
                        Ok(()) => Ok(self),
                        Err(e) => Err(e),
                    }
                }
            )+
        }
    };
}

pub(crate) use {bitfield, bitfield_builder};
