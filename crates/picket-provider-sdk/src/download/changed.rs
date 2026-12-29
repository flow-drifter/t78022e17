//! [`ProviderCheck::of_changed`], for a source that offers a file only when it changed.

use serde_json::Value;

use super::{CheckOutcome, FileCheck, Listing, ProviderCheck};

impl ProviderCheck {
    /// The check of a source that offers only the files that changed lately (`offered`), and those of
    /// `feeds` to download: the module adds a result to `files` for each. The others are unchanged (the
    /// host fails one that it never downloaded).
    ///
    /// Make it once the source's list was read whole: an error there is the check's own (`?`), and
    /// nothing then counts as unchanged.
    pub fn of_changed(feeds: &[FileCheck], offered: Vec<String>) -> (Self, Vec<&FileCheck>) {
        let (download, quiet): (Vec<_>, Vec<_>) = feeds.iter().partition(|f| offered.contains(&f.file));
        let unchanged = || CheckOutcome::Unchanged {
            state: None,
            observed: vec![],
            bytes: 0,
            method: "conditional",
        };
        let check = Self {
            state: Value::Null,
            files: quiet
                .into_iter()
                .map(|f| (f.file.clone(), Ok(unchanged())))
                .collect(),
            listing: Some(Listing {
                files: offered,
                whole: false,
                adds: true,
            }),
        };
        (check, download)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_is_not_offered_is_unchanged() {
        let feeds = ["quiet", "changed"].map(|file| FileCheck {
            file: file.into(),
            last: None,
        });
        let offered = ["changed", "new"].map(String::from).to_vec();
        let (check, download) = ProviderCheck::of_changed(&feeds, offered.clone());
        assert_eq!(download, [&feeds[1]]);
        assert!(
            matches!(&check.files[..], [(file, Ok(CheckOutcome::Unchanged { state: None, .. }))] if file == "quiet"),
            "{:?}",
            check.files
        );
        let listing = check.listing.unwrap();
        assert_eq!(listing.files, offered);
        // The host keeps the files it knew.
        let known = Listing {
            files: ["quiet", "changed"].map(String::from).to_vec(),
            whole: false,
            adds: false,
        };
        let all = listing.after(Some(known)).files;
        assert_eq!(all, ["quiet", "changed", "new"]);
    }

    /// An archive of the changed files is extracted first, which gives the names and the content.
    #[cfg(feature = "testkit")]
    #[tokio::test]
    async fn an_archive_of_the_changed_files() {
        use crate::download::archive::{self, Format, Limits};
        use crate::testkit::{Reply, Staging, TestServer, checked, tar};

        let srv = TestServer::start(&["lists.example"], |_| {
            let members: [(&[u8], u8, &[u8]); 2] =
                [(b"changed", 0, b"one.example\n"), (b"new", 0, b"two.example\n")];
            Reply::ok(tar(&members))
        })
        .await;
        let staging = Staging::new();
        let ctx = staging.ctx(&srv);
        let url = "https://lists.example/changed.tar".parse().unwrap();
        let archive = ctx
            .stage(ctx.send(crate::download::Req::get(url)).await.unwrap())
            .await
            .unwrap();
        let feeds = ["quiet", "changed"].map(|file| FileCheck {
            file: file.into(),
            last: None,
        });
        let wanted = feeds.iter().map(|f| f.file.clone()).collect();
        let mut members = archive::extract_staged(&ctx, archive, Format::Tar, &Limits::default(), wanted)
            .await
            .unwrap();
        let (check, changed) = ProviderCheck::of_changed(&feeds, members.names);
        assert_eq!(changed, [&feeds[1]]);
        let file = members.staged.remove("changed").unwrap();
        let (_, text) = checked(Ok(CheckOutcome::downloaded(file, None, ctx.now, Value::Null)));
        assert_eq!(text, "one.example\n");
        assert_eq!(check.listing.unwrap().files, ["changed", "new"]);
    }
}
