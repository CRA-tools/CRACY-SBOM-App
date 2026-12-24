// Next.js reads this file first; everything else is in next.config.mjs, which
// the platform rewrites from its own template. Keep the app's own settings here.
//
// Next.js 16 refuses the dev server's connection to a browser that opened it
// under any host but localhost, and the page then never gets past "loading".
// The platform's dev server is opened under the platform's own host name and is
// not told that name, so allow every name with a dot and every IPv4 address, as
// Next.js 15 did. Only `next dev` reads this. A pattern cannot match a name
// without a dot: such a host has to be listed here by name.

/** @returns {Promise<import('next').NextConfig>} */
module.exports = async () => {
  const { default: config } = await import("./next.config.mjs");
  return { ...config, allowedDevOrigins: ["**.*"] };
};
