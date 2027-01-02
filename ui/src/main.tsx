import { createRoot } from "react-dom/client";
import { required } from "@/lib/required";
import "./shared/styles.css";
import { LiveApp } from "./live/app";

createRoot(required(document.getElementById("root"), "root element")).render(<LiveApp />);
