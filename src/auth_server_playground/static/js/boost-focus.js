// htmx loads the admin pages without a full reload. The link or button that
// started the load is gone, and screen readers do not announce the new page.
// Move the focus into the new page: to the first field with an error, else to
// the message, else to the title. An error page has no <main>.
document.addEventListener('htmx:after:swap', event => {
    if (event.detail.ctx.target !== document.body) {
        return;
    }
    const page = document.querySelector('body > main') || document.body;
    const invalid = page.querySelector('[aria-invalid="true"]');
    if (invalid) {
        invalid.focus();
        return;
    }
    const target = page.querySelector(':scope > article[role]') || page.querySelector('h2, h1') || page;
    if (!target.hasAttribute('tabindex')) {
        target.setAttribute('tabindex', '-1');
    }
    // A full load starts at the top of the page.
    window.scrollTo(0, 0);
    target.focus({preventScroll: true});
});
