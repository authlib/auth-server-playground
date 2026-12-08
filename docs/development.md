# Development

This page is for people who change the code of the server.

Run the tests:

```bash
uv run pytest
```

Install the Git hooks that check the code style and the commit messages:

```bash
uv run prek install
```

After a change to a translatable string, update the catalog, then translate the new strings in `src/auth_server_playground/translations/fr/LC_MESSAGES/messages.po`:

```bash
uv run prek run pybabel-extract --all-files
uv run pybabel update -i src/auth_server_playground/translations/messages.pot -d src/auth_server_playground/translations
```

The front-end dependencies are listed in `package.json` and copied in `src/auth_server_playground/static/vendor`.
To update one, install the new version and copy its files:

```bash
npm install <PACKAGE>@<VERSION>
npm run vendor
```
