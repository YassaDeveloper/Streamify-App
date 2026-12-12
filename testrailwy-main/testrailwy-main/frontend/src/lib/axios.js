import axios from "axios";

const MODE = import.meta.env?.MODE;
const DEV_API_URL = import.meta.env?.VITE_API_URL || "http://localhost:5001/api";
const BASE_URL = MODE === "development" ? DEV_API_URL : "/api";

export const axiosInstance = axios.create({
  baseURL: BASE_URL,
  withCredentials: true, // send cookies with the request
});
