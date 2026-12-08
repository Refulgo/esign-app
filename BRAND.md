# Brand assets

Refulgo eSign's source code is open source under the [Apache License 2.0](LICENSE). That license covers the **source code only**. It does not cover:

- the names **Refulgo** and **Refulgo eSign**,
- the Refulgo eSign logo (the shield), and
- the app icon and the other icons drawn from it (`build/appicon.png`, `build/darwin/*.icns`).

These are the brand assets of Refulgo eSign, owned by Rares Development Solutions SRL. Section 6 of the Apache License already says it grants no permission to use the project's names or product names.

## Forks and modified versions

You are welcome to fork the code and distribute your own builds. If you distribute a modified version, it must:

- use a **different name**, and a **different logo and app icon**, so that nobody mistakes it for the official app;
- use its own bundle identifier (`BundleID` in `internal/product/product.go` and `productIdentifier` in `build/config.yml`) and its own update feed (`UpdateFeedURL`), or none, so that it neither shares the official app's data nor installs its updates.

You may say that your app is "based on Refulgo eSign" or "a fork of Refulgo eSign", as long as it does not suggest that it is the official app or endorsed by Rares Development Solutions SRL.

Unmodified copies of official releases may be shared under their own name.
