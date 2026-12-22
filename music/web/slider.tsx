import {createSignal, JSX} from 'solid-js';
import classNames from '@helpers/string/classNames';
import {TAB_INDEX} from '@components/plumaMusic/screen';
import styles from '@components/plumaMusic/slider.module.scss';

/** How far a key moves the line, in its units */
const STEP = 5;

/**
 * The line of the player: thin, thicker while it is dragged. A mouse goes to where it is pressed; a
 * finger moves it relatively, so that a second is easy to hit. `onInput` tells every move and
 * `onChange` where it was let go.
 */
export default function Slider(props: {
  value: number,
  max: number,
  label: string,
  /** The value in words, for a screen reader */
  valueText?: string,
  disabled?: boolean,
  onInput?: (value: number) => void,
  onChange: (value: number) => void,
  class?: string,
  style?: JSX.CSSProperties
}) {
  let line!: HTMLDivElement;
  const [dragged, setDragged] = createSignal<number>();
  let start: {x: number, value: number};
  const shown = () => dragged() ?? props.value;
  const clamp = (value: number) => Math.max(0, Math.min(props.max, value));

  const move = (e: PointerEvent) => {
    const {left, width} = line.getBoundingClientRect();
    const value = clamp(start ?
      start.value + (e.clientX - start.x) / width * props.max :
      (e.clientX - left) / width * props.max);
    setDragged(value);
    props.onInput?.(value);
  };

  const finish = (save: boolean) => {
    const value = dragged();
    start = undefined;
    setDragged(undefined);
    if(save && value !== undefined) props.onChange(value);
  };

  return (
    <div
      class={classNames(styles.slider, dragged() !== undefined && styles.active, props.class)}
      style={props.style}
      // * a playback bar follows the tape, not the line
      dir="ltr"
      role="slider"
      tabIndex={TAB_INDEX}
      aria-label={props.label}
      aria-valuemin={0}
      aria-valuemax={Math.round(props.max)}
      aria-valuenow={Math.round(shown())}
      aria-valuetext={props.valueText}
      aria-disabled={props.disabled || undefined}
      onPointerDown={(e) => {
        if(e.button || props.disabled || !props.max) return;
        // * neither the focus of the field beside it nor a swipe of the page
        e.preventDefault();
        e.stopPropagation();
        e.currentTarget.setPointerCapture(e.pointerId);
        start = e.pointerType === 'mouse' ? undefined : {x: e.clientX, value: props.value};
        move(e);
      }}
      onPointerMove={(e) => dragged() !== undefined && move(e)}
      onPointerUp={() => finish(true)}
      onPointerCancel={() => finish(false)}
      onKeyDown={(e) => {
        const by = {ArrowRight: STEP, ArrowUp: STEP, ArrowLeft: -STEP, ArrowDown: -STEP}[e.key];
        if(!by || props.disabled) return;
        e.preventDefault();
        e.stopPropagation();
        const value = clamp(props.value + by * (props.max > 1 ? 1 : .01));
        props.onInput?.(value);
        props.onChange(value);
      }}
    >
      <div class={styles.line} ref={line}>
        <div class={styles.fill} style={{width: (props.max ? shown() / props.max * 100 : 0) + '%'}} />
      </div>
    </div>
  );
}
