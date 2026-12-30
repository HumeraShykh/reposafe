// INERT DEMO ClickFix-style indicator. This file does not launch a dialog.
const prompt =
  'osascript -e \'display dialog "macOS wants to make changes. Enter your password" default answer "" with hidden answer\'';
module.exports = { prompt };
