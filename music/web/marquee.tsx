import {createEffect, createSignal, onCleanup, onMount, Show} from 'solid-js';
import liteMode from '@helpers/liteMode';
import classNames from '@helpers/string/classNames';
import styles from '@components/plumaMusic/marquee.module.scss';

/** Between the end of a name and its beginning, in CSS pixels */
const GAP = 48;
const PIXELS_PER_SECOND = 32;

/** The lines on the screen: one that is out of sight neither measures itself nor moves */
const shown = new WeakMap<Element, (isShown: boolean) => void>();
let observer: IntersectionObserver;
const watch = (element: Element, onChange: (isShown: boolean) => void) => {
  observer ??= new IntersectionObserver((entries) => {
    entries.forEach(({target, isIntersecting}) => shown.get(target)?.(isIntersecting));
  });
  shown.set(element, onChange);
  observer.observe(element);
  return () => {
    shown.delete(element);
    observer.unobserve(element);
  };
};

/** A name in one line: a longer one than its place goes round, so that it can be read to the end */
export default function Marquee(props: {text: string, class?: string, isStill?: boolean}) {
  let line!: HTMLDivElement, name!: HTMLSpanElement;
  const [isShown, setIsShown] = createSignal(false);
  const [length, setLength] = createSignal(0);
  onMount(() => onCleanup(watch(line, setIsShown)));

  createEffect(() => {
    void props.text;
    if(!isShown() || props.isStill || !liteMode.isAvailable('motion')) {
      setLength(0);
      return;
    }

    const measure = () => {
      const {offsetWidth} = name;
      setLength(offsetWidth > line.clientWidth + 1 ? offsetWidth + GAP : 0);
    };
    const resize = new ResizeObserver(measure);
    resize.observe(line);
    resize.observe(name);
    onCleanup(() => resize.disconnect());
  });

  return (
    <div class={classNames(styles.line, props.class)} dir="auto" ref={line}>
      <div
        class={classNames(styles.tape, !!length() && styles.moving)}
        style={{'--length': length() + 'px', '--gap': GAP + 'px', '--time': length() / PIXELS_PER_SECOND + 's'}}
      >
        <span class={styles.name} ref={name}>{props.text}</span>
        <Show when={length()}><span class={styles.again} aria-hidden="true">{props.text}</span></Show>
      </div>
    </div>
  );
}
