/*
 * The pages of the section that are open, one over another, and the place it was left at: a chat, a
 * notification or Back closes them all, and the section opened again starts from where it was.
 */

/** A page and how far it is scrolled */
export type Place<Page> = {page: Page, scroll: number};

/** More pages than anyone goes back through: each asks the server again when it is opened anew */
const KEPT = 8;

/** The slider takes tabs closed at once away one by one, each by its own timer; one closed later was left by itself */
const TOGETHER = 100;

export class Places<Page> {
  private kept: Place<Page>[] = [];
  /** All that were open when the first of them began to close */
  private closing: Place<Page>[];

  /** `left` are the pages still open after the one that closes */
  public close(open: Place<Page>[], left: number) {
    if(!this.closing) {
      this.closing = open.map((place) => ({...place}));
      setTimeout(() => this.closing = undefined, TOGETHER);
    }

    if(!left) {
      const [first, ...rest] = this.closing;
      this.kept = [first, ...rest.slice(-KEPT)];
    }
  }

  /** The pages to open, the lowest first; given once */
  public take() {
    const {kept} = this;
    this.kept = [];
    return kept;
  }

  public forget() {
    this.kept = [];
    this.closing = undefined;
  }
}
