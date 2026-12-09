// Keyboard users must be able to focus and scroll long code examples, including in Safari.
export default function focusableCodeBlocks() {
  function visit(node) {
    if (node.type === 'element' && node.tagName === 'pre') {
      node.properties ??= {};
      node.properties.tabIndex = 0;
    }
    node.children?.forEach(visit);
  }
  return {
    name: 'keyboard-scrollable-code',
    hooks: { postprocessRenderedBlock: ({ renderData }) => visit(renderData.blockAst) },
  };
}
