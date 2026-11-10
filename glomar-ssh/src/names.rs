/// An algorithm `Name` type over a list of every supported name.
macro_rules! algorithm_names {
    ($all:ident: $what:literal) => {
        #[doc = concat!("The name of ", $what, ".")]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct Name(pub(crate) &'static str);

        impl AsRef<str> for Name {
            fn as_ref(&self) -> &str {
                self.0
            }
        }

        impl core::borrow::Borrow<str> for &Name {
            fn borrow(&self) -> &str {
                self.0
            }
        }

        impl core::fmt::Display for Name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(self.0)
            }
        }

        impl TryFrom<&str> for Name {
            type Error = ();

            fn try_from(s: &str) -> Result<Self, ()> {
                $all.iter().find(|n| n.0 == s).map(|n| **n).ok_or(())
            }
        }
    };
}

pub(crate) use algorithm_names;
