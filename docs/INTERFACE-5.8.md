# Interface architecture — 5.8.0

`MainWindow` now owns the application shell: fixed navigation, top toolbar, page stack, service/status strip, theme switching and global results filtering. Existing page widgets remain independent under `interface/pages`.

The dashboard reads the latest persisted findings through `FindingRepository`; its counts and severity distribution are not fabricated. The results page retains the session's JSON export behavior. History displays the latest 500 persisted findings.

The global search currently filters the results table only. The language selector exposes French and English choices, but English localization is not complete. Notification and profile controls are visual entry points/placeholders, not connected account services.

Theme styles are centralized in `MainWindow::applyTheme()`. When introducing new widgets, prefer object names and semantic style selectors so both themes remain consistent.
