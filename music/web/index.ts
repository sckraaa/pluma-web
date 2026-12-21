/*
 * The Music section of Pluma (ADR 0077 of the server repository): the tab of
 * the left sidebar, its pages and the player. ci/patch.py copies this
 * directory, music/web of pluma-web, to src/components/plumaMusic; the build
 * typechecks it with the rest of the sources. The later tasks of the section
 * fill it; until then nothing imports it and the app does not show it.
 */
export {};
