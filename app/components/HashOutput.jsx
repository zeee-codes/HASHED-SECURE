export default function HashOutput({ hash }) {
  const copy = () => {
    navigator.clipboard.writeText(hash);
    alert("Copied!");
  };

  return (
    <div>
      <h3>Generated Hash:</h3>
      <textarea value={hash} readOnly rows={4} cols={50} />
      <br />
      <button onClick={copy}>Copy</button>
    </div>
  );
}