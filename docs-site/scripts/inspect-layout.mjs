// Runs inside the browser. Text ranges avoid treating decorative heading anchors
// and version-select arrows as clipped text.
export function inspectLayout() {
  const visible = element => {
    const box = element.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && getComputedStyle(element).visibility === 'visible';
  };
  const controls = [...document.querySelectorAll('header :is(a, button, select), .sl-menu-button')].filter(visible);
  const bounds = controls.map(element => element.getBoundingClientRect());
  const overlappingControls = bounds.some((a, index) => bounds.slice(index + 1).some(b =>
    Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 &&
    Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1
  ));
  const targets = [
    ...controls,
    ...document.querySelectorAll('main :is(h1, h2, h3, .tagline, .sl-link-card)'),
  ];
  const clipped = targets.filter(visible).filter(element => {
    const box = element.getBoundingClientRect();
    if (box.left < -1 || box.right > innerWidth + 1) return true;
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    for (let node; (node = walker.nextNode());) {
      if (!node.textContent.trim() || node.parentElement.closest('svg, option, .sr-only, .sl-sr-only, [aria-hidden="true"]')) continue;
      let left = 0;
      let right = innerWidth;
      for (let parent = node.parentElement; parent; parent = parent.parentElement) {
        if (!['clip', 'hidden'].includes(getComputedStyle(parent).overflowX)) continue;
        const parentBox = parent.getBoundingClientRect();
        left = Math.max(left, parentBox.left);
        right = Math.min(right, parentBox.right);
      }
      range.selectNodeContents(node);
      if ([...range.getClientRects()].some(rect => rect.width > 0 && (rect.left < left - 2 || rect.right > right + 2))) {
        return true;
      }
    }
    return false;
  }).map(element => element.textContent.trim().slice(0, 100));
  return {
    overflow: document.documentElement.scrollWidth - innerWidth,
    overlappingControls,
    clipped,
    missingImages: [...document.images]
      .filter(image => !image.complete || !image.naturalWidth)
      .map(image => image.src),
  };
}
